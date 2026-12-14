import { expect, test } from 'bun:test'
import { rejects } from 'node:assert/strict'
import { once } from 'node:events'
import { createServer as createHttpServer } from 'node:http'
import { connect, createServer, type AddressInfo } from 'node:net'
import type { Duplex } from 'node:stream'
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

test('built-in SOCKS authorizes each no-auth CONNECT once and still uses ordinary authorization', async () => {
  const manager = createSandboxManager()
  const upstream = createServer(socket => socket.end())
  await new Promise<void>(resolve => upstream.listen(0, resolve))
  const address = upstream.address()
  if (!address || typeof address === 'string')
    throw new Error('No fixture port')
  const upstreamPort = address.port
  let authorized = 0
  let rechecked = 0
  let scopeAllowed = false
  const ordinary: string[] = []
  let revokeDuringAuthorization = false
  let scopeRevoked = false
  const network = {
    allowedDomains: [],
    deniedDomains: [],
    allowUnauthenticatedSocksProxy: true,
    authorizeUnauthenticatedSocksRequest: () => {
      authorized++
      if (!scopeAllowed) return
      return () => {
        rechecked++
        return !scopeRevoked
      }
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
    scopeAllowed = true
    expect(
      (await noAuthRequest('ordinary-denied.example')).subarray(0, 4),
    ).toEqual(Buffer.from([5, 0, 5, 2]))
    expect((await noAuthRequest('localhost')).subarray(0, 4)).toEqual(
      Buffer.from([5, 0, 5, 0]),
    )
    expect(authorized).toBe(3)
    expect(rechecked).toBe(1)
    expect(ordinary).toEqual(['ordinary-denied.example', 'localhost'])
    revokeDuringAuthorization = true
    expect((await noAuthRequest('localhost')).subarray(0, 4)).toEqual(
      Buffer.from([5, 0, 5, 2]),
    )

    manager.updateConfig({
      network: {
        ...network,
        authorizeUnauthenticatedSocksRequest: () => undefined,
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
        authorizeUnauthenticatedSocksRequest: () => () => true,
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
    const config = {
      network: {
        allowedDomains: [],
        deniedDomains: [],
        parentProxy: { noProxy: '127.0.0.1' },
        authorizeUnauthenticatedSocksRequest: async () => {
          if (phase === 'initial scope check') await pauseAuthorization()
          return () => (phase === 'scope recheck' ? pauseAuthorization() : true)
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

test.each(['disconnect', 'buffered EOF', 'payload overflow'] as const)(
  'built-in SOCKS cancels pending CONNECT authorization on %s',
  async reason => {
    const manager = createSandboxManager()
    const dialed = Promise.withResolvers<void>()
    const upstream = createServer(socket => {
      dialed.resolve()
      socket.end()
    })
    const started = Promise.withResolvers<AbortSignal>()
    let client: ReturnType<typeof connect> | undefined
    const finish = Promise.withResolvers<boolean>()
    let listenerSignal: AbortSignal | undefined
    let rechecked = false
    await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
    try {
      const address = upstream.address()
      if (!address || typeof address === 'string')
        throw new Error('No fixture port')
      await manager.initialize(
        {
          network: {
            allowedDomains: [],
            deniedDomains: [],
            parentProxy: { noProxy: '127.0.0.1' },
            authorizeUnauthenticatedSocksRequest: signal => {
              listenerSignal = signal
              return () => {
                rechecked = true
                return true
              }
            },
          },
          filesystem,
        },
        async ({ signal }) => {
          if (!signal) throw new Error('Expected the CONNECT signal')
          started.resolve(signal)
          return finish.promise
        },
      )
      client = connect(manager.getSocksProxyPort()!, '127.0.0.1')
      client.on('error', () => client?.destroy())
      client.write(Buffer.from([5, 1, 0]))
      client.write(request('127.0.0.1', address.port))
      const signal = await started.promise
      expect(signal === listenerSignal).toBe(true)
      switch (reason) {
        case 'disconnect':
          client.destroy()
          break
        case 'buffered EOF':
          client.end(Buffer.from([0, 1, 255]))
          break
        case 'payload overflow':
          client.write(Buffer.alloc(64 * 1024 + 1))
          break
      }
      if (!signal.aborted) {
        await once(signal, 'abort', { signal: AbortSignal.timeout(1_000) })
      }
      finish.resolve(true)
      const result = await Promise.race([
        dialed.promise.then(() => 'dialed'),
        Bun.sleep(50).then(() => 'closed'),
      ])
      expect(result).toBe('closed')
      expect(rechecked).toBe(false)
    } finally {
      client?.destroy()
      finish.resolve(false)
      await manager.reset()
      await new Promise<void>((resolve, reject) =>
        upstream.close(error => (error ? reject(error) : resolve())),
      )
    }
  },
)

test.each(['direct', 'parent'] as const)(
  'built-in SOCKS preserves payload order across approval and %s routing',
  async route => {
    const manager = createSandboxManager()
    const started = Promise.withResolvers<void>()
    const finish = Promise.withResolvers<boolean>()
    const received = Promise.withResolvers<Buffer>()
    const parentConnect = Promise.withResolvers<string | undefined>()
    const openParentTunnel = Promise.withResolvers<void>()
    let upstreamSocket: Duplex | undefined
    const receiveTunnel = (socket: Duplex, head?: Buffer) => {
      upstreamSocket = socket
      const chunks = head?.length ? [head] : []
      socket.on('data', (chunk: Buffer) => chunks.push(chunk))
      socket.on('end', () => received.resolve(Buffer.concat(chunks)))
      socket.on('error', () => socket.destroy())
    }
    const parent = createHttpServer()
    parent.on('connect', (req, socket, head) => {
      receiveTunnel(socket, head)
      parentConnect.resolve(req.url)
      void openParentTunnel.promise.then(() => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      })
    })
    const upstream = route === 'parent' ? parent : createServer(receiveTunnel)
    await new Promise<void>(resolve => upstream.listen(0, '127.0.0.1', resolve))
    const { port } = upstream.address() as AddressInfo
    let client: ReturnType<typeof connect> | undefined
    try {
      const host = route === 'parent' ? 'parent-target.example' : '127.0.0.1'
      const destPort = route === 'parent' ? 443 : port
      await manager.initialize(
        {
          network: {
            allowedDomains: [],
            deniedDomains: [],
            parentProxy:
              route === 'parent'
                ? { https: `http://127.0.0.1:${port}`, noProxy: '' }
                : { noProxy: '127.0.0.1' },
            authorizeUnauthenticatedSocksRequest: () => () => true,
          },
          filesystem,
        },
        () => {
          started.resolve()
          return finish.promise
        },
      )
      client = connect(manager.getSocksProxyPort()!, '127.0.0.1')
      const granted = Promise.withResolvers<Buffer>()
      const response: Buffer[] = []
      let responseLength = 0
      client.on('error', granted.reject)
      client.on('data', (chunk: Buffer) => {
        response.push(chunk)
        responseLength += chunk.length
        if (responseLength >= 12) granted.resolve(Buffer.concat(response))
      })
      const first = Buffer.from([0, 1, 255])
      const pending = Buffer.from('during approval')
      const dialing =
        route === 'parent' ? Buffer.from('during CONNECT') : Buffer.alloc(0)
      const connected = Buffer.from('after SOCKS success')
      client.write(
        Buffer.concat([Buffer.from([5, 1, 0]), request(host, destPort), first]),
      )
      await started.promise
      expect(upstreamSocket).toBeUndefined()
      client.write(pending)
      finish.resolve(true)
      if (route === 'parent') {
        expect(await parentConnect.promise).toBe(`${host}:${destPort}`)
        client.write(dialing)
        openParentTunnel.resolve()
      }
      expect((await granted.promise).subarray(0, 4)).toEqual(
        Buffer.from([5, 0, 5, 0]),
      )
      client.end(connected)
      expect(await received.promise).toEqual(
        Buffer.concat([first, pending, dialing, connected]),
      )
    } finally {
      client?.destroy()
      finish.resolve(false)
      openParentTunnel.resolve()
      await manager.reset()
      upstreamSocket?.destroy()
      await new Promise<void>(resolve => upstream.close(() => resolve()))
    }
  },
)
