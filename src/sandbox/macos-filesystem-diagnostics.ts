import { spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  createDiagnosticLineReader,
  createFilesystemDiagnosticBuffer,
  isDiagnosticPath,
  unavailableDiagnosticCapabilities,
  type FilesystemDiagnostics,
  type InvocationDiagnosticCapabilities,
  type SandboxDiagnostic,
} from './filesystem-diagnostics.js'

const tagPrefix = 'SRT_FS_INVOCATION_'
const seatbeltImage =
  '/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox'
const drainMs = 100

function isCleanMacOSPath(path: string): boolean {
  return (
    isDiagnosticPath(path) &&
    !path.endsWith('…') &&
    !path.endsWith('...') &&
    !path.includes('<private>') &&
    !path.includes('<redacted>')
  )
}

export function parseMacOSFilesystemDenial(
  line: string,
):
  | { tag: string; timestamp: number; diagnostic: SandboxDiagnostic }
  | undefined {
  try {
    const record = JSON.parse(line)
    if (
      record?.eventType !== 'logEvent' ||
      record.processID !== 0 ||
      record.processImagePath !== '/kernel' ||
      record.senderImagePath !== seatbeltImage ||
      typeof record.eventMessage !== 'string' ||
      typeof record.timestamp !== 'string'
    )
      return

    const timestamp = Date.parse(record.timestamp)
    if (!Number.isFinite(timestamp)) return

    // The profile's with-message tag is a separate line in the same log
    // record. A tag embedded in a pathname is not an attribution signal.
    const fsMatch =
      /^Sandbox: [^\r\n]+\(\d+\) deny(?:\(\d+\))? (file-(?:read-(?:data|metadata)|write-(?:create|data|unlink))) (\/[^\r\n]*)\n(SRT_FS_INVOCATION_[a-f0-9]{32})$/.exec(
        record.eventMessage,
      )
    if (fsMatch && fsMatch[0] === record.eventMessage) {
      const [, operation, path, tag] = fsMatch
      if (!operation || !path || !tag || !isCleanMacOSPath(path)) return
      return {
        tag,
        timestamp,
        diagnostic: {
          resource: 'filesystem',
          path,
          access: operation.startsWith('file-read-') ? 'read' : 'write',
          quality: 'kernel-denial',
        },
      }
    }

    const unixMatch =
      /^Sandbox: [^\r\n]+\(\d+\) deny(?:\(\d+\))? (network-(?:outbound|bind)) (\/[^\r\n]*)\n(SRT_FS_INVOCATION_[a-f0-9]{32})$/.exec(
        record.eventMessage,
      )
    if (unixMatch && unixMatch[0] === record.eventMessage) {
      const [, operation, path, tag] = unixMatch
      if (!operation || !path || !tag || !isCleanMacOSPath(path)) return
      return {
        tag,
        timestamp,
        diagnostic: {
          resource: 'unixSockets',
          path,
          access: operation === 'network-outbound' ? 'connect' : 'bind',
          quality: 'kernel-denial',
        },
      }
    }

    const sysSocketMatch =
      /^Sandbox: [^\r\n]+\(\d+\) deny(?:\(\d+\))? system-socket(?: [^\r\n]*)?\n(SRT_FS_INVOCATION_[a-f0-9]{32})$/.exec(
        record.eventMessage,
      )
    if (sysSocketMatch && sysSocketMatch[0] === record.eventMessage) {
      const [, tag] = sysSocketMatch
      if (!tag) return
      return {
        tag,
        timestamp,
        diagnostic: {
          resource: 'unixSockets',
          quality: 'possible-blocked-unix-socket',
        },
      }
    }
    return undefined
  } catch {
    return undefined
  }
}

export interface MacOSDiagnosticsOpenOptions {
  filesystem?: 'exact' | 'none'
  unixSockets?: 'exact' | 'fuzzy' | 'none'
}

interface Scope {
  collect(timestamp: number, diagnostic: SandboxDiagnostic): void
  cancel(): void
}

export function createMacOSFilesystemDiagnosticsMonitor(
  spawnLog = () =>
    spawn(
      '/usr/bin/log',
      [
        'stream',
        '--style',
        'ndjson',
        '--predicate',
        `process == "kernel" AND senderImagePath == "${seatbeltImage}" AND composedMessage CONTAINS "${tagPrefix}"`,
      ],
      { stdio: ['ignore', 'pipe', 'ignore'] },
    ),
  onIdle?: () => void,
) {
  let log: ChildProcess | undefined
  const scopes = new Map<string, Scope>()

  function stopStream() {
    const child = log
    log = undefined
    child?.stdout?.destroy()
    child?.kill()
  }

  function cancelAll() {
    for (const scope of scopes.values()) scope.cancel()
    stopStream()
  }

  function open(
    signal?: AbortSignal,
    options?: MacOSDiagnosticsOpenOptions,
  ): { tag: string; diagnostics: FilesystemDiagnostics } | undefined {
    if (signal?.aborted || scopes.size >= 128) return
    const capabilities: InvocationDiagnosticCapabilities = Object.freeze({
      filesystem: options?.filesystem ?? 'exact',
      unixSockets: options?.unixSockets ?? 'none',
      unauthenticatedSocksProxy: 'none',
    })
    if (!log) {
      try {
        const child = spawnLog()
        log = child
        const read = createDiagnosticLineReader(line => {
          if (log !== child) return
          const record = parseMacOSFilesystemDenial(line)
          if (record)
            scopes.get(record.tag)?.collect(record.timestamp, record.diagnostic)
        })
        child.stdout?.on('data', read)
        const onFailure = () => {
          if (log === child) cancelAll()
        }
        child.stdout?.on('error', onFailure)
        child.on('error', onFailure)
        child.once('close', onFailure)
      } catch {
        return
      }
    }

    const tag = tagPrefix + randomBytes(16).toString('hex')
    const start = Date.now()
    let end = Infinity
    const buffer = createFilesystemDiagnosticBuffer()
    let finishPromise: Promise<readonly SandboxDiagnostic[]> | undefined
    let resolveFinish:
      | ((entries: readonly SandboxDiagnostic[]) => void)
      | undefined
    let timer: ReturnType<typeof setTimeout> | undefined
    let cancelled = false
    const empty: readonly SandboxDiagnostic[] = Object.freeze([])

    function close() {
      scopes.delete(tag)
      clearTimeout(timer)
      signal?.removeEventListener('abort', cancel)
      if (scopes.size === 0) {
        stopStream()
        onIdle?.()
      }
    }
    function cancel() {
      if (cancelled || !scopes.has(tag)) return
      cancelled = true
      buffer.clear()
      close()
      resolveFinish?.(empty)
    }
    scopes.set(tag, {
      collect(timestamp, diagnostic) {
        if (timestamp < start || timestamp > end) return
        if (
          diagnostic.resource === 'filesystem' &&
          capabilities.filesystem === 'none'
        )
          return
        if (
          diagnostic.resource === 'unixSockets' &&
          capabilities.unixSockets === 'none'
        )
          return
        buffer.add(diagnostic)
      },
      cancel,
    })
    signal?.addEventListener('abort', cancel, { once: true })
    return {
      tag,
      diagnostics: {
        get availability() {
          return cancelled ? 'unavailable' : 'enabled'
        },
        get capabilities() {
          return cancelled ? unavailableDiagnosticCapabilities : capabilities
        },
        finish() {
          if (finishPromise) return finishPromise
          if (cancelled) return Promise.resolve(empty)
          end = Date.now()
          finishPromise = new Promise(resolve => {
            resolveFinish = resolve
            timer = setTimeout(() => {
              close()
              resolve(buffer.take())
            }, drainMs)
          })
          return finishPromise
        },
        cancel,
      },
    }
  }

  return { open, cancelAll }
}
