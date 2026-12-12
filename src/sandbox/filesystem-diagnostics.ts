import type { Readable, Writable } from 'node:stream'

export type FilesystemDiagnostic = Readonly<
  { path: string } & (
    | { access: 'read' | 'write'; quality: 'kernel-denial' }
    | { access: 'write'; quality: 'possible-blocked-write' }
  )
>

export interface FilesystemDiagnostics {
  /** Whether collection was configured; this does not guarantee delivery. */
  readonly availability: 'enabled' | 'unavailable'
  /** Call after the invocation exits. Returns only this invocation's observations. */
  finish(): Promise<readonly FilesystemDiagnostic[]>
  /** Discard this invocation's observations (including on spawn failure). */
  cancel(): void
}

export interface SandboxCommandWithDiagnostics {
  command: string
  diagnostics: FilesystemDiagnostics
  /** Present only for an invocation configured by the trusted Linux manager. */
  linuxReport?: {
    readonly fd: 4
    /** Attach the spawned child's private report pipe before waiting for it. */
    attach(stream: Readable): void
    /** Bubblewrap consumes the attested helper snapshot from this host pipe. */
    readonly helperFd: 5
    writeHelper(stream: Writable): void
  }
}

const emptyDiagnostics = Object.freeze([])
export const unavailableFilesystemDiagnostics: FilesystemDiagnostics =
  Object.freeze({
    availability: 'unavailable',
    finish: async () => emptyDiagnostics,
    cancel() {},
  })

export function isDiagnosticPath(path: string): boolean {
  return (
    path.startsWith('/') &&
    Buffer.byteLength(path) <= 4096 &&
    ![...path].some(c => c < ' ' || c === '\x7f' || c === '\ufffd')
  )
}

export function createFilesystemDiagnosticBuffer() {
  const entries = new Map<string, FilesystemDiagnostic>()
  return {
    add(entry: FilesystemDiagnostic) {
      if (entries.size < 64 && isDiagnosticPath(entry.path)) {
        entries.set(`${entry.access}:${entry.path}`, Object.freeze(entry))
      }
    },
    take(): readonly FilesystemDiagnostic[] {
      const result = Object.freeze([...entries.values()])
      entries.clear()
      return result
    },
    clear: () => entries.clear(),
  }
}

/** A record larger than the limit is discarded through its next newline. */
export function createDiagnosticLineReader(
  consume: (line: string) => void,
): (chunk: Buffer) => void {
  const record = Buffer.alloc(32 * 1024)
  let size = 0
  let dropped = false
  return chunk => {
    let start = 0
    while (start < chunk.length) {
      const newline = chunk.indexOf(10, start)
      const end = newline === -1 ? chunk.length : newline
      if (!dropped && size + end - start <= record.length) {
        size += chunk.copy(record, size, start, end)
      } else {
        dropped = true
      }
      if (newline === -1) break
      if (!dropped && size > 0) consume(record.toString('utf8', 0, size))
      size = 0
      dropped = false
      start = end + 1
    }
  }
}

// Package API feature detection, not a promise of availability on this host.
export const supportsInvocationFilesystemDiagnostics = true
