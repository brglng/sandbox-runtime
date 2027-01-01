import { expect, test } from 'bun:test'
import { rejects } from 'node:assert/strict'
import type { ChildProcessByStdio } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { connect } from 'node:net'
import { PassThrough, type Readable } from 'node:stream'
import {
  createSandboxManager,
  supportsInvocationFilesystemDiagnostics,
  supportsInvocationUnauthenticatedSocksDiagnostics,
  supportsInvocationUnixSocketDiagnostics,
} from '../../src/index.js'
import { createLinuxFilesystemDiagnosticsMonitor } from '../../src/sandbox/linux-filesystem-diagnostics.js'
import {
  createMacOSFilesystemDiagnosticsMonitor,
  parseMacOSFilesystemDenial,
} from '../../src/sandbox/macos-filesystem-diagnostics.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'

const seatbelt =
  '/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox'

function macStream(onIdle?: () => void) {
  const stdout = new PassThrough()
  const kill = () => true
  const child = Object.assign(new EventEmitter(), { stdout, kill })
  const monitor = createMacOSFilesystemDiagnosticsMonitor(
    () => child as unknown as ChildProcessByStdio<null, Readable, null>,
    onIdle,
  )
  return { stdout, child, monitor }
}

function macEntry(
  tag: string,
  text: string,
  fields: Record<string, unknown> = {},
) {
  return Buffer.from(
    JSON.stringify({
      eventType: 'logEvent',
      processID: 0,
      processImagePath: '/kernel',
      senderImagePath: seatbelt,
      timestamp: new Date().toISOString(),
      eventMessage: `Sandbox: sh(789) deny(1) ${text}\n${tag}`,
      ...fields,
    }) + '\n',
  )
}

function socksConnectUnauthenticated(
  port: number,
  destHost: string,
  destPort: number,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host: '127.0.0.1', port })
    let stage = 0
    let buf = Buffer.alloc(0)
    const done = (err?: Error) => {
      socket.destroy()
      if (err) reject(err)
      else resolve()
    }
    socket.on('error', () => done())
    socket.once('close', () => done())
    socket.on('connect', () => {
      // SOCKS5 greeting offering only NO_AUTH (0x00)
      socket.write(Buffer.from([0x05, 0x01, 0x00]))
    })
    socket.on('data', chunk => {
      buf = Buffer.concat([buf, chunk])
      if (stage === 0 && buf.length >= 2) {
        const method = buf[1]
        buf = buf.subarray(2)
        if (method !== 0x00) {
          done()
          return
        }
        stage = 1
        const hostBytes = Buffer.from(destHost, 'utf8')
        const req = Buffer.alloc(4 + 1 + hostBytes.length + 2)
        req[0] = 0x05
        req[1] = 0x01 // CONNECT
        req[2] = 0x00
        req[3] = 0x03 // DOMAINNAME
        req[4] = hostBytes.length
        hostBytes.copy(req, 5)
        req.writeUInt16BE(destPort, 5 + hostBytes.length)
        socket.write(req)
      } else if (stage === 1 && buf.length >= 2) {
        done()
      }
    })
  })
}

function socksConnectAuthenticated(
  port: number,
  user: string,
  pass: string,
  destHost: string,
  destPort: number,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host: '127.0.0.1', port })
    let stage = 0
    let buf = Buffer.alloc(0)
    const done = (err?: Error) => {
      socket.destroy()
      if (err) reject(err)
      else resolve()
    }
    socket.on('error', () => done())
    socket.once('close', () => done())
    socket.on('connect', () => {
      // SOCKS5 greeting offering USERPASS (0x02)
      socket.write(Buffer.from([0x05, 0x01, 0x02]))
    })
    socket.on('data', chunk => {
      buf = Buffer.concat([buf, chunk])
      if (stage === 0 && buf.length >= 2) {
        if (buf[1] !== 0x02) {
          done()
          return
        }
        buf = buf.subarray(2)
        stage = 1
        const u = Buffer.from(user, 'utf8')
        const p = Buffer.from(pass, 'utf8')
        socket.write(
          Buffer.concat([
            Buffer.from([0x01, u.length]),
            u,
            Buffer.from([p.length]),
            p,
          ]),
        )
      } else if (stage === 1 && buf.length >= 2) {
        if (buf[1] !== 0x00) {
          done()
          return
        }
        buf = buf.subarray(2)
        stage = 2
        const hostBytes = Buffer.from(destHost, 'utf8')
        const req = Buffer.alloc(4 + 1 + hostBytes.length + 2)
        req[0] = 0x05
        req[1] = 0x01
        req[2] = 0x00
        req[3] = 0x03
        req[4] = hostBytes.length
        hostBytes.copy(req, 5)
        req.writeUInt16BE(destPort, 5 + hostBytes.length)
        socket.write(req)
      } else if (stage === 2 && buf.length >= 2) {
        done()
      }
    })
  })
}

test('feature detection constants are exported and true', () => {
  expect(supportsInvocationFilesystemDiagnostics).toBe(true)
  expect(supportsInvocationUnixSocketDiagnostics).toBe(true)
  expect(supportsInvocationUnauthenticatedSocksDiagnostics).toBe(true)
})

test('macOS diagnostics attribute a split Seatbelt record to one of two identical wrapped commands', async () => {
  const { stdout, monitor } = macStream()
  const one = monitor.open(undefined, {
    filesystem: 'exact',
    unixSockets: 'exact',
  })!
  const two = monitor.open(undefined, {
    filesystem: 'exact',
    unixSockets: 'fuzzy',
  })!
  expect(one.tag).not.toBe(two.tag)
  expect(one.diagnostics.capabilities).toEqual({
    filesystem: 'exact',
    unixSockets: 'exact',
    unauthenticatedSocksProxy: 'none',
  })
  expect(two.diagnostics.capabilities).toEqual({
    filesystem: 'exact',
    unixSockets: 'fuzzy',
    unauthenticatedSocksProxy: 'none',
  })
  const params = {
    command: 'printf fixture',
    binShell: '/bin/sh',
    needsNetworkRestriction: false,
    readConfig: undefined,
    writeConfig: { allowOnly: [], denyWithinAllow: [] },
  }
  const first = wrapCommandWithSandboxMacOS({
    ...params,
    filesystemDiagnosticTag: one.tag,
  })
  const second = wrapCommandWithSandboxMacOS({
    ...params,
    filesystemDiagnosticTag: two.tag,
  })
  expect(first.split(one.tag).join(two.tag)).toBe(second)
  expect(first).not.toContain('CMD64_')
  expect(wrapCommandWithSandboxMacOS(params)).toContain('CMD64_')

  const good = macEntry(one.tag, 'file-write-create /tmp/测试 x')
  const split = good.indexOf(Buffer.from('测')) + 1
  stdout.write(good.subarray(0, split))
  stdout.write(
    Buffer.concat([
      good.subarray(split),
      good,
      macEntry(two.tag, 'file-read-data /tmp/second'),
    ]),
  )
  stdout.write(
    macEntry(
      'SRT_FS_INVOCATION_' + '0'.repeat(32),
      'file-read-data /tmp/unknown',
    ),
  )
  stdout.write(
    macEntry(one.tag, 'file-read-data /tmp/not-kernel', { processID: 88 }),
  )
  stdout.write(
    macEntry(one.tag, 'file-read-data /tmp/not-seatbelt', {
      senderImagePath: '/other',
    }),
  )
  stdout.write(macEntry(one.tag, 'file-write-create relative'))
  stdout.write(macEntry(one.tag, 'file-write-create /tmp/…'))
  // Exact unix socket connect/bind + non-path TCP (ignored) + fuzzy system-socket
  stdout.write(macEntry(one.tag, 'network-outbound /tmp/demo.sock'))
  stdout.write(macEntry(one.tag, 'network-bind /tmp/listen.sock'))
  stdout.write(macEntry(one.tag, 'network-outbound 127.0.0.1:443'))
  stdout.write(macEntry(one.tag, 'network-outbound /tmp/truncated…'))
  stdout.write(macEntry(two.tag, 'system-socket'))
  stdout.write(macEntry(two.tag, 'system-socket domain:AF_UNIX'))
  stdout.write(
    macEntry(one.tag, 'file-read-data /tmp/old', {
      timestamp: new Date(0).toISOString(),
    }),
  )
  stdout.write(macEntry(one.tag, `file-read-data /tmp/ambiguous\n${two.tag}`))
  stdout.write(Buffer.alloc(33 * 1024, 120))
  stdout.write(
    macEntry(one.tag, 'file-read-data /tmp/discard-with-overlong-line'),
  )
  expect(
    await Promise.all([one.diagnostics.finish(), two.diagnostics.finish()]),
  ).toEqual([
    [
      {
        resource: 'filesystem',
        path: '/tmp/测试 x',
        access: 'write',
        quality: 'kernel-denial',
      },
      {
        resource: 'unixSockets',
        path: '/tmp/demo.sock',
        access: 'connect',
        quality: 'kernel-denial',
      },
      {
        resource: 'unixSockets',
        path: '/tmp/listen.sock',
        access: 'bind',
        quality: 'kernel-denial',
      },
    ],
    [
      {
        resource: 'filesystem',
        path: '/tmp/second',
        access: 'read',
        quality: 'kernel-denial',
      },
      {
        resource: 'unixSockets',
        quality: 'possible-blocked-unix-socket',
      },
    ],
  ])
  expect(stdout.destroyed).toBe(true)
})

test('parseMacOSFilesystemDenial validates unix socket paths and system-socket', () => {
  const tag = 'SRT_FS_INVOCATION_' + 'a'.repeat(32)
  expect(
    parseMacOSFilesystemDenial(
      macEntry(tag, 'network-outbound 127.0.0.1:443').toString('utf8'),
    ),
  ).toBeUndefined()
  expect(
    parseMacOSFilesystemDenial(
      macEntry(tag, 'network-bind /var/run/<private>').toString('utf8'),
    ),
  ).toBeUndefined()
  expect(
    parseMacOSFilesystemDenial(
      macEntry(tag, 'network-outbound /tmp/a.sock').toString('utf8'),
    )?.diagnostic,
  ).toEqual({
    resource: 'unixSockets',
    path: '/tmp/a.sock',
    access: 'connect',
    quality: 'kernel-denial',
  })
  expect(
    parseMacOSFilesystemDenial(
      macEntry(tag, 'network-bind /tmp/b.sock').toString('utf8'),
    )?.diagnostic,
  ).toEqual({
    resource: 'unixSockets',
    path: '/tmp/b.sock',
    access: 'bind',
    quality: 'kernel-denial',
  })
  expect(
    parseMacOSFilesystemDenial(macEntry(tag, 'system-socket').toString('utf8'))
      ?.diagnostic,
  ).toEqual({
    resource: 'unixSockets',
    quality: 'possible-blocked-unix-socket',
  })
})

test('macOS discards buffered events when aborted or the log stream fails', async () => {
  const { stdout, child, monitor } = macStream()
  const controller = new AbortController()
  const one = monitor.open(controller.signal, {
    filesystem: 'exact',
    unixSockets: 'exact',
  })!
  const two = monitor.open()!
  stdout.write(macEntry(one.tag, 'file-read-data /tmp/one'))
  stdout.write(macEntry(two.tag, 'file-read-data /tmp/two'))
  const pending = one.diagnostics.finish()
  controller.abort()
  expect(one.diagnostics.capabilities).toEqual({
    filesystem: 'none',
    unixSockets: 'none',
    unauthenticatedSocksProxy: 'none',
  })
  expect(await pending).toEqual([])
  expect(stdout.destroyed).toBe(false)
  child.emit('close')
  expect(two.diagnostics.availability).toBe('unavailable')
  expect(two.diagnostics.capabilities).toEqual({
    filesystem: 'none',
    unixSockets: 'none',
    unauthenticatedSocksProxy: 'none',
  })
  expect(await two.diagnostics.finish()).toEqual([])
  expect(stdout.destroyed).toBe(true)
})

function linuxEntry(tag: string, fields: Record<string, unknown>) {
  return JSON.stringify({ invocation: tag, ...fields }) + '\n'
}

test('Linux diagnostics require a scoped ready record, report capabilities, and emit bounded fs + unix hints', async () => {
  const monitor = createLinuxFilesystemDiagnosticsMonitor()
  const one = monitor.open(undefined, { filesystem: true, unixSockets: true })!
  const two = monitor.open(undefined, { filesystem: false, unixSockets: true })!
  const three = monitor.open(undefined, {
    filesystem: true,
    unixSockets: false,
  })!
  expect(one.diagnostics.capabilities).toEqual({
    filesystem: 'fuzzy',
    unixSockets: 'fuzzy',
    unauthenticatedSocksProxy: 'none',
  })
  expect(two.diagnostics.capabilities).toEqual({
    filesystem: 'none',
    unixSockets: 'fuzzy',
    unauthenticatedSocksProxy: 'none',
  })
  const a = new PassThrough()
  const b = new PassThrough()
  const c = new PassThrough()
  one.linuxReport.attach(a)
  two.linuxReport.attach(b)
  three.linuxReport.attach(c)
  a.write(linuxEntry(one.tag, { path: '/tmp/pre-ready' }))
  a.write(linuxEntry(one.tag, { unixSocketBlocked: true }))
  a.write(
    linuxEntry(two.tag, { ready: true, filesystem: true, unixSockets: true }),
  )
  a.write(
    linuxEntry(one.tag, { ready: true, filesystem: true, unixSockets: true }),
  )
  a.write(linuxEntry(two.tag, { path: '/tmp/wrong-scope' }))
  a.write('non-json\n')
  a.write(linuxEntry(one.tag, { path: 'relative' }))
  a.write(linuxEntry(one.tag, { path: '/tmp/control\nchar' }))
  a.write(linuxEntry(one.tag, { path: '/' + 'x'.repeat(4096) }))
  const split = linuxEntry(one.tag, { path: '/tmp/0' })
  a.write(split.slice(0, 10))
  a.write(split.slice(10))
  for (let i = 0; i < 70; i++)
    a.write(linuxEntry(one.tag, { path: `/tmp/${i}` }))
  a.write(linuxEntry(one.tag, { unixSocketBlocked: true }))
  a.write(linuxEntry(one.tag, { unixSocketBlocked: true }))
  a.end()

  // restrict-unix-only: filesystem=false ignores fs paths, keeps unixSocketBlocked
  b.write(
    linuxEntry(two.tag, { ready: true, filesystem: false, unixSockets: true }),
  )
  b.write(linuxEntry(two.tag, { path: '/tmp/ignored-when-fs-disabled' }))
  b.write(linuxEntry(two.tag, { unixSocketBlocked: true }))
  b.end()

  // Missing ready -> unavailable
  c.end(linuxEntry(three.tag, { path: '/tmp/no-ready' }))

  const [hints, unixOnly, noReady] = await Promise.all([
    one.diagnostics.finish(),
    two.diagnostics.finish(),
    three.diagnostics.finish(),
  ])
  expect(hints).toHaveLength(65)
  expect(hints[0]).toEqual({
    resource: 'filesystem',
    path: '/tmp/0',
    access: 'write',
    quality: 'possible-blocked-write',
  })
  const lastFs = hints[63]
  expect(lastFs?.resource === 'filesystem' ? lastFs.path : undefined).toBe(
    '/tmp/63',
  )
  expect(hints[64]).toEqual({
    resource: 'unixSockets',
    quality: 'possible-blocked-unix-socket',
  })
  expect(unixOnly).toEqual([
    {
      resource: 'unixSockets',
      quality: 'possible-blocked-unix-socket',
    },
  ])
  expect(two.diagnostics.capabilities).toEqual({
    filesystem: 'none',
    unixSockets: 'fuzzy',
    unauthenticatedSocksProxy: 'none',
  })
  expect(noReady).toEqual([])
  expect(three.diagnostics.availability).toBe('unavailable')
  expect(three.diagnostics.capabilities).toEqual({
    filesystem: 'none',
    unixSockets: 'none',
    unauthenticatedSocksProxy: 'none',
  })
  expect(a.destroyed).toBe(true)
  expect(b.destroyed).toBe(true)
  expect(c.destroyed).toBe(true)
})

test('Linux abort, missing fd, late attachment and manager reset drop results', async () => {
  const monitor = createLinuxFilesystemDiagnosticsMonitor()
  const controller = new AbortController()
  const one = monitor.open(controller.signal)!
  const a = new PassThrough()
  one.linuxReport.attach(a)
  a.write(
    linuxEntry(one.tag, { ready: true, filesystem: true, unixSockets: false }),
  )
  a.write(linuxEntry(one.tag, { path: '/tmp/cancelled' }))
  const result = one.diagnostics.finish()
  controller.abort()
  expect(await result).toEqual([])
  expect(a.destroyed).toBe(true)

  const two = monitor.open()!
  expect(await two.diagnostics.finish()).toEqual([])
  const late = new PassThrough()
  two.linuxReport.attach(late)
  expect(late.destroyed).toBe(true)
  const three = monitor.open()!
  monitor.cancelAll()
  expect(three.diagnostics.availability).toBe('unavailable')
  expect(await three.diagnostics.finish()).toEqual([])
})

test('macOS collector notifies idle once after finish, cancellation or stream failure', async () => {
  let idle = 0
  const { monitor, child } = macStream(() => idle++)
  const first = monitor.open()!
  const second = monitor.open()!
  await first.diagnostics.finish()
  expect(idle).toBe(0)
  second.diagnostics.cancel()
  second.diagnostics.cancel()
  expect(idle).toBe(1)

  const pending = monitor.open()!
  const drained = pending.diagnostics.finish()
  child.emit('error', new Error('synthetic stream failure'))
  expect(await drained).toEqual([])
  expect(idle).toBe(2)
  monitor.cancelAll()
  expect(idle).toBe(2)
})

test.skipIf(process.platform !== 'darwin')(
  'macOS manager releases diagnostics-only process cleanup without dropping initialized cleanup',
  async () => {
    const bare = createSandboxManager()
    const initialized = createSandboxManager()
    const filesystem = { allowWrite: [], denyWrite: [], denyRead: [] }
    const signals = ['exit', 'SIGINT', 'SIGTERM'] as const
    const counts = () => signals.map(signal => process.listenerCount(signal))
    const baseline = counts()
    const active = baseline.map(value => value + 1)
    try {
      await rejects(
        bare.wrapWithFilesystemOnlyDiagnostics(
          ':',
          '/nonexistent-srt-diagnostics-shell',
          filesystem,
        ),
        /not found in PATH/,
      )
      expect(counts()).toEqual(baseline)

      const one = await bare.wrapWithFilesystemOnlyDiagnostics(
        ':',
        '/bin/sh',
        filesystem,
      )
      const two = await bare.wrapWithFilesystemOnlyDiagnostics(
        ':',
        '/bin/sh',
        filesystem,
      )
      expect(counts()).toEqual(active)
      await one.diagnostics.finish()
      expect(counts()).toEqual(active)
      two.diagnostics.cancel()
      expect(counts()).toEqual(baseline)

      const abort = new AbortController()
      await bare.wrapWithFilesystemOnlyDiagnostics(
        ':',
        '/bin/sh',
        filesystem,
        abort.signal,
      )
      expect(counts()).toEqual(active)
      abort.abort()
      expect(counts()).toEqual(baseline)

      await initialized.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem,
      })
      expect(counts()).toEqual(active)
      const scoped = await initialized.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
      )
      expect(scoped.diagnostics.availability).toBe('enabled')
      expect(scoped.diagnostics.capabilities).toEqual({
        filesystem: 'exact',
        unixSockets: 'fuzzy',
        unauthenticatedSocksProxy: 'exact',
      })
      await scoped.diagnostics.finish()
      expect(counts()).toEqual(active)
    } finally {
      await Promise.all([bare.reset(), initialized.reset()])
    }
    expect(counts()).toEqual(baseline)
  },
)

test.skipIf(process.platform !== 'darwin')(
  'SOCKS proxy diagnostics record unauthenticated/unauthorized denials, skip domain-filtered denials, and isolate concurrent scopes',
  async () => {
    const manager = createSandboxManager()
    const filesystem = { allowWrite: [], denyWrite: [], denyRead: [] }
    try {
      await manager.initialize({
        network: {
          allowedDomains: ['allowed.example'],
          deniedDomains: [],
          allowUnixSocketPaths: ['/tmp/example.sock'],
        },
        filesystem,
      })
      const socksPort = manager.getSocksProxyPort()!
      expect(socksPort).toBeGreaterThan(0)

      // 1. Single active scope: unauthenticated refusal recorded with exact capability
      const first = await manager.wrapWithSandboxDiagnostics(':', '/bin/sh')
      expect(first.diagnostics.capabilities).toEqual({
        filesystem: 'exact',
        unixSockets: 'exact',
        unauthenticatedSocksProxy: 'exact',
      })
      await socksConnectUnauthenticated(socksPort, 'unauth.example', 443)
      const firstEntries = await first.diagnostics.finish()
      expect(firstEntries).toEqual([
        {
          resource: 'unauthenticatedSocksProxy',
          endpoint: `127.0.0.1:${socksPort}`,
          quality: 'proxy-denial',
          destinationHost: 'unauth.example',
          destinationPort: 443,
        },
      ])

      // 2. Concurrent overlapping scopes -> ambiguous, capability becomes 'none', buffers cleared
      const overlapA = await manager.wrapWithSandboxDiagnostics(':', '/bin/sh')
      await socksConnectUnauthenticated(socksPort, 'before-overlap.example', 80)
      const overlapB = await manager.wrapWithSandboxDiagnostics(':', '/bin/sh')
      expect(overlapA.diagnostics.capabilities.unauthenticatedSocksProxy).toBe(
        'none',
      )
      expect(overlapB.diagnostics.capabilities.unauthenticatedSocksProxy).toBe(
        'none',
      )
      await socksConnectUnauthenticated(socksPort, 'during-overlap.example', 80)
      const [entriesA, entriesB] = await Promise.all([
        overlapA.diagnostics.finish(),
        overlapB.diagnostics.finish(),
      ])
      expect(entriesA).toEqual([])
      expect(entriesB).toEqual([])

      // 3. Domain-filtered authenticated request does NOT emit unauthenticatedSocksProxy
      const authScope = await manager.wrapWithSandboxDiagnostics(':', '/bin/sh')
      const tokenMatch = /socks5h:\/\/srt\.[^:]+:([^@]+)@/.exec(
        authScope.command,
      )
      expect(tokenMatch?.[1]).toBeDefined()
      await socksConnectAuthenticated(
        socksPort,
        'srt',
        tokenMatch![1]!,
        'blocked.example',
        443,
      )
      expect(await authScope.diagnostics.finish()).toEqual([])
    } finally {
      await manager.reset()
    }

    // 4. Scoped unauthenticated authorization: unauthorized refusal emits proxy-denial
    const authzManager = createSandboxManager()
    try {
      await authzManager.initialize({
        network: {
          allowedDomains: ['allowed.example'],
          deniedDomains: [],
          authorizeUnauthenticatedSocksRequest: async () => undefined,
        },
        filesystem,
      })
      const socksPort = authzManager.getSocksProxyPort()!
      const scope = await authzManager.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
      )
      expect(scope.diagnostics.capabilities.unauthenticatedSocksProxy).toBe(
        'exact',
      )
      await socksConnectUnauthenticated(socksPort, 'allowed.example', 443)
      expect(await scope.diagnostics.finish()).toEqual([
        {
          resource: 'unauthenticatedSocksProxy',
          endpoint: `127.0.0.1:${socksPort}`,
          quality: 'proxy-denial',
          destinationHost: 'allowed.example',
          destinationPort: 443,
        },
      ])
    } finally {
      await authzManager.reset()
    }

    // 5. Deferred refusal started under scope A must not leak into scope B
    const deferredManager = createSandboxManager()
    let releaseAuthA: (() => void) | undefined
    let authAStartedResolve: (() => void) | undefined
    const authAStarted = new Promise<void>(resolve => {
      authAStartedResolve = resolve
    })
    let authCalls = 0
    try {
      await deferredManager.initialize({
        network: {
          allowedDomains: ['allowed.example'],
          deniedDomains: [],
          authorizeUnauthenticatedSocksRequest: async () => {
            authCalls += 1
            if (authCalls === 1) {
              authAStartedResolve?.()
              await new Promise<void>(resolve => {
                releaseAuthA = resolve
              })
            }
            return undefined
          },
        },
        filesystem,
      })
      const socksPort = deferredManager.getSocksProxyPort()!
      const scopeA = await deferredManager.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
      )
      const connectA = socksConnectUnauthenticated(
        socksPort,
        'deferred-a.example',
        443,
      )
      await authAStarted
      scopeA.diagnostics.cancel()
      const scopeB = await deferredManager.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
      )
      expect(scopeB.diagnostics.capabilities.unauthenticatedSocksProxy).toBe(
        'exact',
      )
      releaseAuthA?.()
      await connectA
      expect(await scopeB.diagnostics.finish()).toEqual([])
    } finally {
      releaseAuthA?.()
      await deferredManager.reset()
    }

    // 6. Cancelling, aborting, or resetting during pending composed finish()
    //    suppresses SOCKS observations and marks capabilities unavailable.
    const pendingManager = createSandboxManager()
    try {
      await pendingManager.initialize({
        network: {
          allowedDomains: ['allowed.example'],
          deniedDomains: [],
        },
        filesystem,
      })
      const socksPort = pendingManager.getSocksProxyPort()!

      // 6a. Direct cancel() while OS drain is pending
      const cancelScope = await pendingManager.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
      )
      await socksConnectUnauthenticated(socksPort, 'cancel-drain.example', 443)
      const cancelPending = cancelScope.diagnostics.finish()
      cancelScope.diagnostics.cancel()
      expect(cancelScope.diagnostics.availability).toBe('unavailable')
      expect(cancelScope.diagnostics.capabilities).toEqual({
        filesystem: 'none',
        unixSockets: 'none',
        unauthenticatedSocksProxy: 'none',
      })
      expect(await cancelPending).toEqual([])

      // 6b. AbortSignal fired while OS drain is pending
      const abortController = new AbortController()
      const abortScope = await pendingManager.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
        undefined,
        abortController.signal,
      )
      await socksConnectUnauthenticated(socksPort, 'abort-drain.example', 443)
      const abortPending = abortScope.diagnostics.finish()
      abortController.abort()
      expect(abortScope.diagnostics.availability).toBe('unavailable')
      expect(abortScope.diagnostics.capabilities).toEqual({
        filesystem: 'none',
        unixSockets: 'none',
        unauthenticatedSocksProxy: 'none',
      })
      expect(await abortPending).toEqual([])

      // 6c. manager.reset() while OS drain is pending
      const resetScope = await pendingManager.wrapWithSandboxDiagnostics(
        ':',
        '/bin/sh',
      )
      await socksConnectUnauthenticated(socksPort, 'reset-drain.example', 443)
      const resetPending = resetScope.diagnostics.finish()
      const resetDone = pendingManager.reset()
      expect(resetScope.diagnostics.availability).toBe('unavailable')
      expect(resetScope.diagnostics.capabilities).toEqual({
        filesystem: 'none',
        unixSockets: 'none',
        unauthenticatedSocksProxy: 'none',
      })
      expect(await resetPending).toEqual([])
      await resetDone
    } finally {
      await pendingManager.reset()
    }
  },
)
