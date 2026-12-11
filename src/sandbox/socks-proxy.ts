import type { Socket } from 'net'
import { createServer, type Socks5Server } from '@pondwader/socks5-server'
import { logForDebugging } from '../utils/debug.js'
import type { ResolvedParentProxy } from './parent-proxy.js'
import {
  connectViaParentProxy,
  dialDirect,
  isValidHost,
  selectParentProxyUrl,
  shouldBypassParentProxy,
} from './parent-proxy.js'

export interface SocksProxyServerOptions {
  filter(port: number, host: string): Promise<boolean> | boolean

  /**
   * Optional upstream HTTP proxy. When present, SOCKS CONNECT requests are
   * tunnelled through the parent's HTTP CONNECT instead of dialing directly.
   * NO_PROXY-matched hosts still connect directly.
   */
  parentProxy?: ResolvedParentProxy

  /**
   * Per-session token (same value as the HTTP proxy's). When set, the
   * server requires SOCKS5 username/password auth and only accepts
   * user "srt" with this token as the password.
   */
  proxyAuthToken?: string

  filterUnauthenticatedDestination?: (
    host: string,
    port: number,
  ) => boolean | Promise<boolean>

  getConfigRevision?: () => object | undefined
}

export interface SocksProxyWrapper {
  /**
   * Hand an already-accepted socket to the SOCKS state machine. Used by the
   * mux front-end after first-byte sniffing. The socket must carry the full
   * SOCKS greeting starting at byte 0 (i.e. any peeked bytes already
   * `unshift()`ed back). Replicates the library's own accept path
   * (`setNoDelay()` + `_handleConnection`) and tracks the socket so
   * `close()` can force-destroy it.
   */
  handleConnection(socket: Socket): void
  /** Force-destroy all injected connections. */
  close(): Promise<void>
}

export function createSocksProxyServer(
  options: SocksProxyServerOptions,
): SocksProxyWrapper {
  const socksServer = createServer()
  const noAuthServer =
    options.proxyAuthToken && options.filterUnauthenticatedDestination
      ? createServer()
      : undefined

  if (options.proxyAuthToken) {
    socksServer.setAuthHandler((conn, accept, deny) => {
      if (conn.username === 'srt' && conn.password === options.proxyAuthToken) {
        accept()
      } else {
        logForDebugging('SOCKS auth rejected', { level: 'error' })
        deny()
      }
    })
  }

  const { getConfigRevision } = options
  const validateDestination =
    (
      checkUnauthenticated: boolean,
    ): NonNullable<Socks5Server['rulesetValidator']> =>
    async (conn, accept) => {
      try {
        const revision = getConfigRevision?.()
        const hostname = conn.destAddress
        const port = conn.destPort

        // SOCKS5 DOMAINNAME is a raw length-prefixed byte string with zero
        // validation from the protocol or the library. Reject control chars
        // (null bytes, CRLF) here so they never reach the allowlist matcher,
        // where string suffix matching would be trivially fooled.
        if (!isValidHost(hostname)) {
          logForDebugging(
            `Rejecting malformed SOCKS host: ${JSON.stringify(hostname)}`,
            { level: 'error' },
          )
          return false
        }

        if (
          checkUnauthenticated &&
          options.filterUnauthenticatedDestination &&
          (await options.filterUnauthenticatedDestination(hostname, port)) !==
            true
        ) {
          return false
        }

        if (getConfigRevision?.() !== revision) return false

        logForDebugging(`Connection request to ${hostname}:${port}`)

        const allowed = await options.filter(port, hostname)

        if (!allowed) {
          logForDebugging(`Connection blocked to ${hostname}:${port}`, {
            level: 'error',
          })
          return false
        }

        if (getConfigRevision?.() !== revision) return false

        // Scoped policy can also change independently of the runtime config.
        // Recheck it after ordinary authorization (which can await a prompt).
        if (
          checkUnauthenticated &&
          options.filterUnauthenticatedDestination &&
          (await options.filterUnauthenticatedDestination(hostname, port)) !==
            true
        ) {
          return false
        }

        if (getConfigRevision?.() !== revision) return false

        logForDebugging(`Connection allowed to ${hostname}:${port}`)
        // The library awaits returned booleans. Accept synchronously with the
        // final revision check so no update can intervene before dialing.
        if (getConfigRevision) accept()
        return true
      } catch (error) {
        logForDebugging(`Error validating connection: ${error}`, {
          level: 'error',
        })
        return false
      }
    }

  // Override the default connection handler so we can route through a parent
  // HTTP proxy when one is configured. The default handler does a straight
  // net.connect() which fails when direct egress is blocked.
  const connectDestination: Socks5Server['connectionHandler'] = (
    conn,
    sendStatus,
  ) => {
    const host = conn.destAddress
    const port = conn.destPort

    // Track client liveness so we can abort the upstream dial if they bail.
    let clientGone = false
    let upstreamRef: Socket | undefined
    conn.socket.once('close', () => {
      clientGone = true
      upstreamRef?.destroy()
    })
    conn.socket.on('error', () => upstreamRef?.destroy())

    // SOCKS is an opaque TCP tunnel — semantically identical to HTTP
    // CONNECT — so always prefer HTTPS_PROXY if set, regardless of dest port.
    const parentUrl =
      options.parentProxy && !shouldBypassParentProxy(options.parentProxy, host)
        ? selectParentProxyUrl(options.parentProxy, { isHttps: true })
        : undefined

    const open = parentUrl
      ? connectViaParentProxy(parentUrl, host, port)
      : dialDirect(host, port)

    open
      .then(upstream => {
        upstreamRef = upstream
        upstream.on('error', () => conn.socket.destroy())
        if (clientGone) {
          upstream.destroy()
          return
        }
        sendStatus('REQUEST_GRANTED')
        upstream.pipe(conn.socket)
        conn.socket.pipe(upstream)
        upstream.on('close', () => conn.socket.destroy())
      })
      .catch(err => {
        logForDebugging(
          `SOCKS connect to ${host}:${port} failed: ${(err as Error).message}`,
          { level: 'error' },
        )
        if (!clientGone) {
          try {
            sendStatus('HOST_UNREACHABLE')
          } catch {
            // socket may have closed between the check and the write
          }
        }
      })
  }
  socksServer.setRulesetValidator(validateDestination(!options.proxyAuthToken))
  socksServer.setConnectionHandler(connectDestination)
  noAuthServer?.setRulesetValidator(validateDestination(true))
  noAuthServer?.setConnectionHandler(connectDestination)

  // Track every injected client socket so close() can tear them down
  // immediately. A SOCKS connection mid-`dialDirect()` (30s timeout) or
  // mid-relay would otherwise hold reset() open past bun's test timeout.
  // The library's internal net.Server is never .listen()ed — the mux owns
  // accept — so there's no listener to close; we only destroy sockets.
  const openSockets = new Set<Socket>()

  return {
    handleConnection(socket: Socket): void {
      socket.setNoDelay()
      openSockets.add(socket)
      socket.once('close', () => openSockets.delete(socket))
      if (noAuthServer) {
        dispatchSocksGreeting(socket, socksServer, noAuthServer)
      } else {
        socksServer._handleConnection(socket)
      }
    },
    async close(): Promise<void> {
      for (const socket of openSockets) socket.destroy()
      openSockets.clear()
    },
  }
}

// The SOCKS library selects exactly one method per server. Inspect only the
// bounded greeting and pass the unmodified byte stream to the selected parser.
// Prefer authentication whenever it was offered; a failed login never falls back.
function dispatchSocksGreeting(
  socket: Socket,
  authenticated: Socks5Server,
  noAuth: Socks5Server,
): void {
  let header: Buffer | undefined
  const timer = setTimeout(() => socket.destroy(), 10_000)
  timer.unref()
  const cleanup = () => {
    clearTimeout(timer)
    socket.off('readable', readGreeting)
    socket.off('close', cleanup)
    socket.off('end', cleanup)
  }
  function readGreeting() {
    if (!header) {
      header = (socket.read(2) as Buffer | null) ?? undefined
      if (!header) return
      if (header[0] !== 5 || header[1] === 0 || header[1]! > 128) {
        cleanup()
        socket.destroy()
        return
      }
    }
    const methods = socket.read(header[1]) as Buffer | null
    if (!methods) return
    cleanup()
    // Restore one buffer including any already received request bytes. The
    // library requeues unread bytes from each data event at the tail.
    const pending = socket.read() as Buffer | null
    socket.unshift(
      Buffer.concat(pending ? [header, methods, pending] : [header, methods]),
    )
    const server =
      methods.includes(2) || !methods.includes(0) ? authenticated : noAuth
    server._handleConnection(socket)
  }
  socket.once('close', cleanup)
  socket.once('end', cleanup)
  socket.on('readable', readGreeting)
  readGreeting()
}
