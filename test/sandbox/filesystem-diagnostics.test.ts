import { expect, test } from 'bun:test'
import { rejects } from 'node:assert/strict'
import type { ChildProcessByStdio } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { PassThrough, type Readable } from 'node:stream'
import { createSandboxManager } from '../../src/index.js'
import { createLinuxFilesystemDiagnosticsMonitor } from '../../src/sandbox/linux-filesystem-diagnostics.js'
import { createMacOSFilesystemDiagnosticsMonitor } from '../../src/sandbox/macos-filesystem-diagnostics.js'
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

test('macOS diagnostics attribute a split Seatbelt record to one of two identical wrapped commands', async () => {
  const { stdout, monitor } = macStream()
  const one = monitor.open()!
  const two = monitor.open()!
  expect(one.tag).not.toBe(two.tag)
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
  stdout.write(macEntry(one.tag, 'network-outbound /tmp/not-filesystem'))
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
    [{ path: '/tmp/测试 x', access: 'write', quality: 'kernel-denial' }],
    [{ path: '/tmp/second', access: 'read', quality: 'kernel-denial' }],
  ])
  expect(stdout.destroyed).toBe(true)
})

test('macOS discards buffered events when aborted or the log stream fails', async () => {
  const { stdout, child, monitor } = macStream()
  const controller = new AbortController()
  const one = monitor.open(controller.signal)!
  const two = monitor.open()!
  stdout.write(macEntry(one.tag, 'file-read-data /tmp/one'))
  stdout.write(macEntry(two.tag, 'file-read-data /tmp/two'))
  const pending = one.diagnostics.finish()
  controller.abort()
  expect(await pending).toEqual([])
  expect(stdout.destroyed).toBe(false)
  child.emit('close')
  expect(two.diagnostics.availability).toBe('unavailable')
  expect(await two.diagnostics.finish()).toEqual([])
  expect(stdout.destroyed).toBe(true)
})

function linuxEntry(tag: string, fields: Record<string, unknown>) {
  return JSON.stringify({ invocation: tag, ...fields }) + '\n'
}

test('Linux diagnostics require a scoped ready record, reject other scopes and return only bounded write hints', async () => {
  const monitor = createLinuxFilesystemDiagnosticsMonitor()
  const one = monitor.open()!
  const two = monitor.open()!
  const a = new PassThrough()
  const b = new PassThrough()
  one.linuxReport.attach(a)
  two.linuxReport.attach(b)
  a.write(linuxEntry(one.tag, { path: '/tmp/pre-ready' }))
  a.write(linuxEntry(two.tag, { ready: true }))
  a.write(linuxEntry(one.tag, { ready: true }))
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
  a.end()
  b.end(linuxEntry(two.tag, { path: '/tmp/no-ready' }))
  const [hints, other] = await Promise.all([
    one.diagnostics.finish(),
    two.diagnostics.finish(),
  ])
  expect(hints).toHaveLength(64)
  expect(hints[0]).toEqual({
    path: '/tmp/0',
    access: 'write',
    quality: 'possible-blocked-write',
  })
  expect(hints.at(-1)?.path).toBe('/tmp/63')
  expect(other).toEqual([])
  expect(two.diagnostics.availability).toBe('unavailable')
  expect(a.destroyed).toBe(true)
  expect(b.destroyed).toBe(true)
})

test('Linux abort, missing fd, late attachment and manager reset drop results', async () => {
  const monitor = createLinuxFilesystemDiagnosticsMonitor()
  const controller = new AbortController()
  const one = monitor.open(controller.signal)!
  const a = new PassThrough()
  one.linuxReport.attach(a)
  a.write(linuxEntry(one.tag, { ready: true }))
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
      await scoped.diagnostics.finish()
      expect(counts()).toEqual(active)
    } finally {
      await Promise.all([bare.reset(), initialized.reset()])
    }
    expect(counts()).toEqual(baseline)
  },
)
