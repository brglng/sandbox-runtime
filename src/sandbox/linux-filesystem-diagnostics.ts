import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  type BigIntStats,
} from 'node:fs'
import type { Readable, Writable } from 'node:stream'
import { createHash, randomBytes } from 'node:crypto'
import {
  createDiagnosticLineReader,
  createFilesystemDiagnosticBuffer,
  unavailableDiagnosticCapabilities,
  type FilesystemDiagnostics,
  type InvocationDiagnosticCapabilities,
  type SandboxCommandWithDiagnostics,
  type SandboxDiagnostic,
} from './filesystem-diagnostics.js'

export const linuxFilesystemReportFd = 4
export const linuxFilesystemHelperFd = 5

export interface LinuxDiagnosticsOpenOptions {
  filesystem?: boolean
  unixSockets?: boolean
}

export interface LinuxFilesystemDiagnosticsScope {
  tag: string
  diagnostics: FilesystemDiagnostics
  linuxReport: Pick<
    NonNullable<SandboxCommandWithDiagnostics['linuxReport']>,
    'fd' | 'attach'
  >
}

export function createLinuxFilesystemDiagnosticsMonitor(onIdle?: () => void) {
  const active = new Set<() => void>()
  return {
    cancelAll() {
      for (const cancel of active) cancel()
    },
    open(
      signal?: AbortSignal,
      options?: LinuxDiagnosticsOpenOptions,
    ): LinuxFilesystemDiagnosticsScope | undefined {
      if (signal?.aborted || active.size >= 128) return
      const tag = randomBytes(16).toString('hex')
      const buffer = createFilesystemDiagnosticBuffer()
      const configuredFs = options?.filesystem ?? true
      const configuredUnix = options?.unixSockets ?? false
      let stream: Readable | undefined
      let ready = false
      let fsReady = false
      let unixReady = false
      let closed = false
      let cancelled = false
      let timer: ReturnType<typeof setTimeout> | undefined
      let finishPromise: Promise<readonly SandboxDiagnostic[]> | undefined
      let resolveFinish:
        | ((entries: readonly SandboxDiagnostic[]) => void)
        | undefined

      function currentCapabilities(): InvocationDiagnosticCapabilities {
        if (cancelled || (closed && !ready)) {
          return unavailableDiagnosticCapabilities
        }
        const fsActive = ready ? fsReady : configuredFs
        const unixActive = ready ? unixReady : configuredUnix
        return Object.freeze({
          filesystem: fsActive ? 'fuzzy' : 'none',
          unixSockets: unixActive ? 'fuzzy' : 'none',
          unauthenticatedSocksProxy: 'none',
        })
      }

      function release() {
        active.delete(cancel)
        signal?.removeEventListener('abort', cancel)
        clearTimeout(timer)
        stream?.destroy()
        if (active.size === 0) onIdle?.()
      }
      function cancel() {
        if (!active.has(cancel)) return
        cancelled = true
        buffer.clear()
        release()
        resolveFinish?.(Object.freeze([]))
      }
      function complete() {
        if (!active.has(cancel)) return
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
                  if (record.ready === true) {
                    ready = true
                    fsReady = record.filesystem === true
                    unixReady = record.unixSockets === true
                  } else if (
                    ready &&
                    unixReady &&
                    record.unixSocketBlocked === true
                  ) {
                    buffer.add({
                      resource: 'unixSockets',
                      quality: 'possible-blocked-unix-socket',
                    })
                  } else if (
                    ready &&
                    fsReady &&
                    typeof record.path === 'string'
                  ) {
                    buffer.add({
                      resource: 'filesystem',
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
          get capabilities() {
            return currentCapabilities()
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

// Capture trusted package bytes before any workload; never reopen for a launch.
export function snapshotLinuxDiagnosticsHelper(
  path: string | undefined,
  trustedManifest: URL,
  arch: string,
) {
  const machine = arch === 'x64' ? 62 : arch === 'arm64' ? 183 : undefined
  if (!path || machine === undefined) return
  let fd: number | undefined
  try {
    // The native build generates this manifest and the JS build installs it
    // beside the runtime module, independently of the executable's location.
    const manifest = JSON.parse(readFileSync(trustedManifest, 'utf8'))
    if (
      manifest?.abi !== 'srt-invocation-diagnostics-v2' ||
      manifest.arch !== arch ||
      typeof manifest.sha256 !== 'string'
    )
      return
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
    if (
      statIdentity(fstatSync(fd, { bigint: true })) !== identity ||
      bytes.length < 64 ||
      bytes.readUInt32BE(0) !== 0x7f454c46 ||
      bytes[4] !== 2 ||
      bytes[5] !== 1 ||
      bytes[6] !== 1 ||
      // Linux can execute ET_EXEC and static position-independent ET_DYN.
      ![2, 3].includes(bytes.readUInt16LE(16)) ||
      bytes.readUInt16LE(18) !== machine ||
      createHash('sha256').update(bytes).digest('hex') !== manifest.sha256
    )
      return
    // Each transfer owns its copy; neither callers nor the workload can mutate
    // the launcher's snapshot. The consumer supplies the trusted host pipe.
    return (sink: Writable) => sink.end(Buffer.from(bytes))
  } catch {
    return
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}
