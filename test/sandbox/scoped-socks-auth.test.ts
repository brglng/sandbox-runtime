import { expect, test } from 'bun:test'
import { rejects } from 'node:assert/strict'
import { connect, createServer } from 'node:net'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'

const filesystem = { denyRead: [], allowWrite: [], denyWrite: [] }

async function exchange(
  port: number,
  frames: Buffer[],
  replyBytes: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1', () => {
      for (const frame of frames) socket.write(frame)
    })
    const chunks: Buffer[] = []
    let received = 0
    socket.setTimeout(3_000, () =>
      socket.destroy(new Error('Proxy test timed out')),
    )
    socket.on('error', reject)
    socket.on('data', (data: Buffer) => {
      received += data.length
      chunks.push(data)
      if (received >= replyBytes) socket.destroy()
    })
    socket.on('close', () => resolve(Buffer.concat(chunks)))
  })
}

function request(host: string, port: number): Buffer {
  const name = Buffer.from(host)
  return Buffer.concat([
    Buffer.from([5, 1, 0, 3, name.length]),
    name,
    Buffer.from([port >> 8, port & 255]),
  ])
}

test('built-in SOCKS no-auth is destination-scoped and still uses ordinary authorization', async () => {
  const manager = createSandboxManager()
  const upstream = createServer(socket => socket.end())
  await new Promise<void>(resolve => upstream.listen(0, resolve))
  const address = upstream.address()
  if (!address || typeof address === 'string')
    throw new Error('No fixture port')
  const upstreamPort = address.port
  const scoped: string[] = []
  const ordinary: string[] = []
  let revokeDuringAuthorization = false
  let scopeRevoked = false
  const network = {
    allowedDomains: [],
    deniedDomains: [],
    allowUnauthenticatedSocksProxy: true,
    filterUnauthenticatedSocksDestination: (host: string) => {
      scoped.push(host)
      return (
        !scopeRevoked &&
        (host === 'localhost' || host === 'ordinary-denied.example')
      )
    },
  }
  try {
    await manager.initialize({ network, filesystem }, async ({ host }) => {
      ordinary.push(host)
      if (revokeDuringAuthorization) scopeRevoked = true
      return host === 'localhost'
    })
    const port = manager.getSocksProxyPort()!
    const noAuth = Buffer.from([5, 1, 0])
    const noAuthRequest = async (host: string) =>
      exchange(
        port,
        [
          noAuth.subarray(0, 1),
          noAuth.subarray(1),
          request(host, upstreamPort),
        ],
        12,
      )
    expect((await noAuthRequest('not-scoped.example')).subarray(0, 4)).toEqual(
      Buffer.from([5, 0, 5, 2]),
    )
    expect(
      (await noAuthRequest('ordinary-denied.example')).subarray(0, 4),
    ).toEqual(Buffer.from([5, 0, 5, 2]))
    expect((await noAuthRequest('localhost')).subarray(0, 4)).toEqual(
      Buffer.from([5, 0, 5, 0]),
    )
    expect(scoped).toEqual([
      'not-scoped.example',
      'ordinary-denied.example',
      'localhost',
      'localhost',
    ])
    expect(ordinary).toEqual(['ordinary-denied.example', 'localhost'])
    revokeDuringAuthorization = true
    expect((await noAuthRequest('localhost')).subarray(0, 4)).toEqual(
      Buffer.from([5, 0, 5, 2]),
    )

    manager.updateConfig({
      network: {
        ...network,
        filterUnauthenticatedSocksDestination: () => false,
      },
      filesystem,
    })
    expect((await noAuthRequest('localhost')).subarray(0, 4)).toEqual(
      Buffer.from([5, 0, 5, 2]),
    )
    const token = Buffer.from(manager.getProxyAuthToken()!)
    const greeting = Buffer.from([5, 2, 0, 2])
    const login = Buffer.concat([
      Buffer.from([1, 3]),
      Buffer.from('srt'),
      Buffer.from([token.length]),
      token,
    ])
    expect(
      (
        await exchange(
          port,
          [greeting, login, request('localhost', upstreamPort)],
          14,
        )
      ).subarray(0, 6),
    ).toEqual(Buffer.from([5, 2, 1, 0, 5, 0]))
    const http = await exchange(
      port,
      [
        Buffer.from(
          'CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n',
        ),
      ],
      12,
    )
    expect(http.toString()).toMatch(/^HTTP\/1\.1 407 /)
  } finally {
    await manager.reset()
    await new Promise<void>((resolve, reject) =>
      upstream.close(error => (error ? reject(error) : resolve())),
    )
  }
})

for (const proxyPort of ['httpProxyPort', 'socksProxyPort'] as const) {
  test(`scoped SOCKS rejects ${proxyPort} at initialization and update`, async () => {
    const manager = createSandboxManager()
    const config = {
      network: {
        allowedDomains: [],
        deniedDomains: [],
        filterUnauthenticatedSocksDestination: () => true,
      },
      filesystem,
    }
    const external = {
      ...config,
      network: { ...config.network, [proxyPort]: 1080 },
    }
    const error = 'cannot be used with external HTTP or SOCKS proxy ports'
    try {
      await rejects(manager.initialize(external), new RegExp(error))
      expect(manager.getConfig()).toBeUndefined()

      await manager.initialize(config)
      await rejects(manager.initialize(external), new RegExp(error))
      expect(() => manager.updateConfig(external)).toThrow(error)
      expect(manager.getConfig()).toBe(config)
      expect(manager.getProxyAuthToken()).toBeDefined()
    } finally {
      await manager.reset()
    }
  })
}

for (const phase of [
  'initial scope check',
  'ordinary authorization',
  'scope recheck',
]) {
  test(`scoped SOCKS rejects a pending connection when config changes during ${phase}`, async () => {
    const manager = createSandboxManager()
    let accepted = 0
    const upstream = createServer(socket => {
      accepted++
      socket.end()
    })
    let authorizationStarted!: () => void
    const started = new Promise<void>(resolve => {
      authorizationStarted = resolve
    })
    let finishAuthorization!: (allowed: boolean) => void
    const pending = new Promise<boolean>(resolve => {
      finishAuthorization = resolve
    })
    const pauseAuthorization = () => {
      authorizationStarted()
      return pending
    }
    let scopeChecks = 0
    const config = {
      network: {
        allowedDomains: [],
        deniedDomains: [],
        parentProxy: { noProxy: '127.0.0.1' },
        filterUnauthenticatedSocksDestination: () => {
          scopeChecks++
          if (
            (phase === 'initial scope check' && scopeChecks === 1) ||
            (phase === 'scope recheck' && scopeChecks === 2)
          ) {
            return pauseAuthorization()
          }
          return true
        },
      },
      filesystem,
    }
    await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
    try {
      const address = upstream.address()
      if (!address || typeof address === 'string')
        throw new Error('No fixture port')
      await manager.initialize(config, async () =>
        phase === 'ordinary authorization' ? pauseAuthorization() : true,
      )
      const reply = exchange(
        manager.getSocksProxyPort()!,
        [Buffer.from([5, 1, 0]), request('127.0.0.1', address.port)],
        12,
      )
      await Promise.race([
        started,
        reply.then(() => {
          throw new Error('SOCKS replied before authorization started')
        }),
      ])
      manager.updateConfig(config)
      finishAuthorization(true)
      expect((await reply).subarray(0, 4)).toEqual(Buffer.from([5, 0, 5, 2]))
      expect(accepted).toBe(0)
    } finally {
      finishAuthorization(false)
      await manager.reset()
      await new Promise<void>((resolve, reject) =>
        upstream.close(error => (error ? reject(error) : resolve())),
      )
    }
  })
}
