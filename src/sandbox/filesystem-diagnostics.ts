import type { Readable, Writable } from 'node:stream'

export type ResourceDiagnosticPrecision = 'exact' | 'fuzzy' | 'none'

export type InvocationDiagnosticCapabilities = Readonly<{
  filesystem: ResourceDiagnosticPrecision
  unixSockets: ResourceDiagnosticPrecision
  unauthenticatedSocksProxy: ResourceDiagnosticPrecision
}>

export type FilesystemDiagnostic = Readonly<
  { resource: 'filesystem'; path: string } & (
    | { access: 'read' | 'write'; quality: 'kernel-denial' }
    | { access: 'write'; quality: 'possible-blocked-write' }
  )
>

export type UnixSocketDiagnostic = Readonly<
  | {
      resource: 'unixSockets'
      path: string
      access: 'connect' | 'bind'
      quality: 'kernel-denial'
    }
  | {
      resource: 'unixSockets'
      quality: 'possible-blocked-unix-socket'
    }
>

export type UnauthenticatedSocksProxyDiagnostic = Readonly<{
  resource: 'unauthenticatedSocksProxy'
  endpoint: string
  quality: 'proxy-denial'
  destinationHost?: string
  destinationPort?: number
}>

export type SandboxDiagnostic =
  | FilesystemDiagnostic
  | UnixSocketDiagnostic
  | UnauthenticatedSocksProxyDiagnostic

export interface FilesystemDiagnostics {
  /** Whether collection was configured; this does not guarantee delivery. */
  readonly availability: 'enabled' | 'unavailable'
  /** Per-resource diagnostic precision for this invocation. */
  readonly capabilities: InvocationDiagnosticCapabilities
  /** Call after the invocation exits. Returns only this invocation's observations. */
  finish(): Promise<readonly SandboxDiagnostic[]>
  /** Discard this invocation's observations (including on spawn failure). */
  cancel(): void
}

export type InvocationDiagnostics = FilesystemDiagnostics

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

const emptyDiagnostics: readonly SandboxDiagnostic[] = Object.freeze([])
export const unavailableDiagnosticCapabilities: InvocationDiagnosticCapabilities =
  Object.freeze({
    filesystem: 'none',
    unixSockets: 'none',
    unauthenticatedSocksProxy: 'none',
  })

export const unavailableFilesystemDiagnostics: FilesystemDiagnostics =
  Object.freeze({
    availability: 'unavailable',
    capabilities: unavailableDiagnosticCapabilities,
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

function isDiagnosticPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535
}

function isDiagnosticSocksEndpoint(endpoint: string): boolean {
  const match = /^127\.0\.0\.1:(\d+)$/.exec(endpoint)
  if (!match?.[1]) return false
  return isDiagnosticPort(Number(match[1]))
}

function isDiagnosticHost(host: string): boolean {
  return (
    host.length > 0 &&
    Buffer.byteLength(host) <= 255 &&
    ![...host].some(c => c <= ' ' || c === '\x7f' || c === '\ufffd')
  )
}

export function createFilesystemDiagnosticBuffer() {
  const fsEntries = new Map<string, FilesystemDiagnostic>()
  const unixExact = new Map<string, UnixSocketDiagnostic>()
  let unixFuzzy: UnixSocketDiagnostic | undefined
  const socksEntries = new Map<string, UnauthenticatedSocksProxyDiagnostic>()
  return {
    add(entry: SandboxDiagnostic) {
      switch (entry.resource) {
        case 'filesystem':
          if (fsEntries.size < 64 && isDiagnosticPath(entry.path)) {
            fsEntries.set(`${entry.access}:${entry.path}`, Object.freeze(entry))
          }
          break
        case 'unixSockets':
          if (entry.quality === 'kernel-denial') {
            if (unixExact.size < 64 && isDiagnosticPath(entry.path)) {
              unixExact.set(
                `${entry.access}:${entry.path}`,
                Object.freeze(entry),
              )
            }
          } else {
            unixFuzzy ??= Object.freeze(entry)
          }
          break
        case 'unauthenticatedSocksProxy':
          if (
            socksEntries.size < 32 &&
            isDiagnosticSocksEndpoint(entry.endpoint) &&
            (entry.destinationHost === undefined ||
              isDiagnosticHost(entry.destinationHost)) &&
            (entry.destinationPort === undefined ||
              isDiagnosticPort(entry.destinationPort))
          ) {
            socksEntries.set(
              `${entry.endpoint}:${entry.destinationHost ?? ''}:${entry.destinationPort ?? ''}`,
              Object.freeze(entry),
            )
          }
          break
      }
    },
    take(): readonly SandboxDiagnostic[] {
      const result = Object.freeze([
        ...fsEntries.values(),
        ...unixExact.values(),
        ...(unixFuzzy ? [unixFuzzy] : []),
        ...socksEntries.values(),
      ])
      fsEntries.clear()
      unixExact.clear()
      unixFuzzy = undefined
      socksEntries.clear()
      return result
    },
    clear() {
      fsEntries.clear()
      unixExact.clear()
      unixFuzzy = undefined
      socksEntries.clear()
    },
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
export const supportsInvocationUnixSocketDiagnostics = true
export const supportsInvocationUnauthenticatedSocksDiagnostics = true
