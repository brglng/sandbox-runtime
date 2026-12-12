import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  type BigIntStats,
} from 'node:fs'
import type { Writable } from 'node:stream'
import { randomBytes } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { createTrustedLinuxSandboxManager } from '../../../src/index.js'
import { getBundledApplySeccompPath } from '../../../src/sandbox/generate-seccomp-filter.js'
import { quote } from '../../../src/utils/shell-quote.js'
import type { Readable } from 'node:stream'
import {
  createDiagnosticLineReader,
  createFilesystemDiagnosticBuffer,
  type FilesystemDiagnostic,
  type FilesystemDiagnostics,
  type SandboxCommandWithDiagnostics,
} from '../../../src/sandbox/filesystem-diagnostics.js'

export const linuxFilesystemReportFd = 4
export const linuxFilesystemHelperFd = 5

export function createLinuxFilesystemDiagnosticsMonitor() {
  const active = new Set<() => void>()
  return {
    cancelAll() {
      for (const cancel of active) cancel()
    },
    open(signal?: AbortSignal):
      | ({ tag: string } & Required<{
          diagnostics: FilesystemDiagnostics
          linuxReport: Pick<
            NonNullable<SandboxCommandWithDiagnostics['linuxReport']>,
            'fd' | 'attach'
          >
        }>)
      | undefined {
      if (signal?.aborted || active.size >= 128) return
      const tag = randomBytes(16).toString('hex')
      const buffer = createFilesystemDiagnosticBuffer()
      let stream: Readable | undefined
      let ready = false
      let closed = false
      let cancelled = false
      let timer: ReturnType<typeof setTimeout> | undefined
      let finishPromise: Promise<readonly FilesystemDiagnostic[]> | undefined
      let resolveFinish:
        | ((entries: readonly FilesystemDiagnostic[]) => void)
        | undefined

      function release() {
        active.delete(cancel)
        signal?.removeEventListener('abort', cancel)
        clearTimeout(timer)
        stream?.destroy()
      }
      function cancel() {
        if (!active.has(cancel)) return
        cancelled = true
        buffer.clear()
        release()
        resolveFinish?.(Object.freeze([]))
      }
      function complete() {
        release()
        resolveFinish?.(buffer.take())
      }
      function onClose() {
        closed = true
        if (finishPromise && !cancelled) complete()
      }
      active.add(cancel)
      signal?.addEventListener('abort', cancel, { once: true })
      return {
        tag,
        linuxReport: {
          fd: linuxFilesystemReportFd,
          attach(source) {
            if (cancelled || !active.has(cancel) || stream) {
              if (source !== stream) source.destroy()
              return
            }
            stream = source
            source.on('error', onClose)
            source.once('close', onClose)
            source.once('end', onClose)
            source.on(
              'data',
              createDiagnosticLineReader(line => {
                if (cancelled || closed) return
                try {
                  const record = JSON.parse(line)
                  if (record?.invocation !== tag) return
                  if (record.ready === true) ready = true
                  else if (ready && typeof record.path === 'string') {
                    buffer.add({
                      path: record.path,
                      access: 'write',
                      quality: 'possible-blocked-write',
                    })
                  }
                } catch {
                  // Malformed or dropped packet. Never infer a path from it.
                }
              }),
            )
            if (source.destroyed || source.readableEnded) onClose()
          },
        },
        diagnostics: {
          get availability() {
            return cancelled || (closed && !ready) ? 'unavailable' : 'enabled'
          },
          cancel,
          finish() {
            if (finishPromise) return finishPromise
            if (cancelled) return Promise.resolve(Object.freeze([]))
            finishPromise = new Promise(resolve => {
              resolveFinish = resolve
            })
            if (!stream || closed) {
              closed = true
              complete()
            } else {
              timer = setTimeout(() => {
                closed = true
                complete()
              }, 100)
            }
            return finishPromise
          },
        },
      }
    },
  }
}

function statIdentity(stat: BigIntStats): string {
  return [
    stat.dev,
    stat.ino,
    stat.uid,
    stat.mode,
    stat.size,
    stat.ctimeNs,
  ].join(':')
}

// Capture once from the native test build; never reopen this pathname for a launch.
export function snapshotLinuxDiagnosticsHelper(path: string | undefined) {
  if (!path) return
  let fd: number | undefined
  try {
    const identity = statIdentity(lstatSync(path, { bigint: true }))
    fd = openSync(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    )
    const stat = fstatSync(fd, { bigint: true })
    if (
      !stat.isFile() ||
      statIdentity(stat) !== identity ||
      stat.size < 1n ||
      stat.size > 4_194_304n
    )
      return
    const bytes = Buffer.alloc(Number(stat.size))
    for (let read = 0; read < bytes.length; ) {
      const n = readSync(fd, bytes, read, bytes.length - read, read)
      if (!n) return
      read += n
    }
    if (statIdentity(fstatSync(fd, { bigint: true })) !== identity) return
    // Each transfer owns its copy; neither callers nor the workload can mutate
    // the launcher's snapshot. The consumer supplies the trusted host pipe.
    return (sink: Writable) => sink.end(Buffer.from(bytes))
  } catch {
    return
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

// Parse arguments emitted by the trusted wrapper without running bwrap or
// evaluating any command bytes originally handled by quote().
export function trustedWrapperArgv(wrapped: string): string[] {
  const parsed = spawnSync(
    '/bin/sh',
    ['-c', `set -- ${wrapped}\nprintf '%s\\0' "$@"`],
    {
      encoding: 'utf8',
    },
  )
  if (parsed.status !== 0) throw new Error('Invalid trusted fixture wrapper')
  return parsed.stdout.split('\0').slice(0, -1)
}

/** The experiment consumes a regular trusted wrapper only in the test tree. */
export function renderLinuxDiagnosticsFixture(
  wrapped: string,
  tag: string,
  network: boolean,
  seccomp: string,
): string {
  const argv = trustedWrapperArgv(wrapped)
  const boundary = argv.indexOf('--')
  if (boundary < 0 || !argv.slice(0, boundary).includes('--proc')) {
    throw new Error('Experimental diagnostics require isolated /proc')
  }
  let workload = argv.slice(boundary + 1)
  let bridge: string[] = []
  if (network) {
    const [shell, flag, script] = workload
    const marker = 'socks_pid=$!\n'
    const bridgeEnd = script?.indexOf(marker) ?? -1
    if (!shell || flag !== '-c' || !script || bridgeEnd < 0) {
      throw new Error('Expected trusted network bridge fixture')
    }
    const tail = bridgeEnd + marker.length
    bridge = ['--bridge', shell, script.slice(0, tail) + 'printf R; wait']
    const [filter, ...rest] = trustedWrapperArgv(script.slice(tail))
    if (filter !== seccomp) throw new Error('Unexpected fixture Unix filter')
    workload = rest
  }
  if (workload[3] !== 'srt-env' || !workload[4]?.startsWith('/dev/.srt-env-')) {
    throw new Error('Expected trusted workload restore fixture')
  }
  const helper = `/dev/.srt-helper-${randomBytes(16).toString('hex')}`
  return quote([
    ...argv.slice(0, boundary),
    '--perms',
    '0500',
    '--ro-bind-data',
    String(linuxFilesystemHelperFd),
    helper,
    '--',
    helper,
    network ? 'restrict-unix' : 'observe-only',
    tag,
    ...bridge,
    '--',
    ...workload,
  ])
}

export function createTrustedLinuxDiagnosticsFixture() {
  const testHelper = fileURLToPath(
    new URL('./.native/apply-seccomp-diagnostics-v1', import.meta.url),
  )
  const writeHelper = snapshotLinuxDiagnosticsHelper(testHelper)
  const seccomp = getBundledApplySeccompPath()
  if (!writeHelper || !seccomp)
    throw new Error('Build the Linux diagnostics fixture first')
  const launch = createTrustedLinuxSandboxManager()
  const monitor = createLinuxFilesystemDiagnosticsMonitor()
  return {
    ...launch,
    wrapFixture(
      wrapped: SandboxCommandWithDiagnostics,
      network: boolean,
    ): SandboxCommandWithDiagnostics {
      const scope = monitor.open()
      if (!scope) throw new Error('Linux diagnostics fixture scope unavailable')
      try {
        return {
          command: renderLinuxDiagnosticsFixture(
            wrapped.command,
            scope.tag,
            network,
            seccomp,
          ),
          diagnostics: scope.diagnostics,
          linuxReport: {
            ...scope.linuxReport,
            helperFd: linuxFilesystemHelperFd,
            writeHelper,
          },
        }
      } catch (error) {
        scope.diagnostics.cancel()
        throw error
      }
    },
    cancelReports: monitor.cancelAll,
  }
}
