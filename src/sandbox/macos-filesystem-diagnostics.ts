import { spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  createDiagnosticLineReader,
  createFilesystemDiagnosticBuffer,
  isDiagnosticPath,
  type FilesystemDiagnostic,
  type FilesystemDiagnostics,
} from './filesystem-diagnostics.js'

const tagPrefix = 'SRT_FS_INVOCATION_'
const seatbeltImage =
  '/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox'
const drainMs = 100

export function parseMacOSFilesystemDenial(
  line: string,
):
  | { tag: string; timestamp: number; diagnostic: FilesystemDiagnostic }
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

    // The profile's with-message tag is a separate line in the same log
    // record. A tag embedded in a pathname is not an attribution signal.
    const match =
      /^Sandbox: [^\r\n]+\(\d+\) deny(?:\(\d+\))? (file-(?:read-(?:data|metadata)|write-(?:create|data|unlink))) (\/[^\r\n]*)\n(SRT_FS_INVOCATION_[a-f0-9]{32})$/.exec(
        record.eventMessage,
      )
    if (!match || match[0] !== record.eventMessage) return
    const [, operation, path, tag] = match
    if (
      !operation ||
      !path ||
      !tag ||
      !isDiagnosticPath(path) ||
      path.endsWith('…') ||
      path.endsWith('...') ||
      path.includes('<private>') ||
      path.includes('<redacted>')
    )
      return
    const timestamp = Date.parse(record.timestamp)
    if (!Number.isFinite(timestamp)) return
    return {
      tag,
      timestamp,
      diagnostic: {
        path,
        access: operation.startsWith('file-read-') ? 'read' : 'write',
        quality: 'kernel-denial',
      },
    }
  } catch {
    return undefined
  }
}

interface Scope {
  collect(timestamp: number, diagnostic: FilesystemDiagnostic): void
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
  ): { tag: string; diagnostics: FilesystemDiagnostics } | undefined {
    if (signal?.aborted || scopes.size >= 128) return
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
    let finishPromise: Promise<readonly FilesystemDiagnostic[]> | undefined
    let resolveFinish:
      | ((entries: readonly FilesystemDiagnostic[]) => void)
      | undefined
    let timer: ReturnType<typeof setTimeout> | undefined
    let cancelled = false
    const empty = Object.freeze([])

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
        if (timestamp >= start && timestamp <= end) buffer.add(diagnostic)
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
