import { connect, type Socket } from 'net'
import type { Duplex } from 'node:stream'
import { createServer, type Socks5Server } from '@pondwader/socks5-server'
import { logForDebugging } from '../utils/debug.js'
import type { DirectLookup, ResolvedParentProxy } from './parent-proxy.js'
import { isResolvedAddressDenied } from './resolved-address-guard.js'
import {
  canonicalizeHost,
  connectViaParentProxy,
  dialDirect,
  isValidHost,
  openConnectTunnel,
  selectParentProxyUrl,
  shouldBypassParentProxy,
} from './parent-proxy.js'
import {
  encodedCommandFromProxyUser,
  PROXY_AUTH_USER,
} from './sandbox-utils.js'

const MAX_PENDING_SOCKS_PAYLOAD_BYTES = 64 * 1024

type RecheckSocksRequest = () => boolean | Promise<boolean>
export type AuthorizeUnauthenticatedSocksRequest = (
  signal: AbortSignal,
) => RecheckSocksRequest | undefined | Promise<RecheckSocksRequest | undefined>

export type UnauthenticatedSocksRefusalInfo = {
  destinationHost?: string
  destinationPort?: number
  reason: 'unauthenticated' | 'unauthorized'
}

export interface SocksProxyServerOptions {
  filter(
    port: number,
    host: string,
    signal: AbortSignal,
    encodedCommand?: string,
  ): Promise<boolean> | boolean

  /**
   * Unix socket path of the MITM proxy that carries connections to this host,
   * or undefined for a host it does not cover. Called with the canonical host,
   * after `filter` has allowed it. A returned path is the only route tried: an
   * HTTP CONNECT into that socket, never parentProxy or a direct dial.
   */
  getMitmSocketPath?(host: string): string | undefined

  /**
   * Optional upstream HTTP proxy. When present, SOCKS CONNECT requests (those
   * not routed via mitmProxy) are tunnelled through the parent's HTTP CONNECT
   * instead of dialing directly. NO_PROXY-matched hosts still connect directly.
   */
  parentProxy?: ResolvedParentProxy

  /**
   * Direct-dial name resolution (see HttpProxyServerOptions.lookupFor); a
   * refusal is answered "not allowed by ruleset". Not consulted for the
   * mitmProxy or parentProxy routes.
   */
  lookupFor?: DirectLookup

  /**
   * Per-session token (same value as the HTTP proxy's). When set, the
   * server requires SOCKS5 username/password auth and only accepts
   * usernames "srt" and "srt.<encodedCommand>" with this token as the password.
   */
  proxyAuthToken?: string

  authorizeUnauthenticatedRequest?: AuthorizeUnauthenticatedSocksRequest

  getConfigRevision?: () => object | undefined

  /**
   * Consulted for a client that cannot authenticate (it offered no
   * username/password method — e.g. BSD `nc -X 5`, the stock macOS ssh
   * ProxyCommand). Such a connection is NEVER tunnelled; this decides what
   * the refusal says. Return `deniedReason` when the destination matches an
   * explicit deny rule (the caller may also record the violation);
   * return `{}` for everything else. Must not prompt the user — the peer
   * is unauthenticated.
   *
   * Reason copy guidance: OpenSSH truncates the printed disconnect
   * description (~400 chars) and octal-escapes non-ASCII, so keep reasons
   * for SSH-ported deny entries short, imperative-first, and ASCII.
   */
  probeUnauthenticated?(
    port: number,
    host: string,
  ): Promise<{ deniedReason?: string }>

  /**
   * When true, every SOCKS CONNECT is refused at the handshake with
   * "general SOCKS server failure", before the allowlist is consulted and
   * before anything is dialled. A SOCKS tunnel is opaque, so nothing sent
   * through it could pass the HTTP proxy's filterRequest. Set it together
   * with HttpProxyServerOptions.refuseOpaqueTunnels.
   */
  refuseOpaqueTunnels?: boolean

  /** Called for each CONNECT refused under refuseOpaqueTunnels. */
  onTunnelRefused?(port: number, host: string, encodedCommand?: string): void

  /** Called when an unauthenticated SOCKS5 connection is refused or unauthorized. */
  onUnauthenticatedRefused?(info: UnauthenticatedSocksRefusalInfo): void

  /**
   * Called synchronously when a SOCKS connection is accepted to capture the
   * diagnostic scope active at connection start. If provided, any later
   * unauthenticated/unauthorized refusal on that socket is reported only
   * through the returned callback (or discarded if undefined), preventing
   * deferred refusals from leaking into a subsequent invocation scope.
   */
  beginUnauthenticatedAttempt?():
    | ((info: UnauthenticatedSocksRefusalInfo) => void)
    | undefined
}

// VER, REP=0x01 (general SOCKS server failure), RSV, ATYP=IPv4, 0.0.0.0:0.
const SOCKS_REPLY_GENERAL_FAILURE = Buffer.from([5, 1, 0, 1, 0, 0, 0, 0, 0, 0])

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
    options.proxyAuthToken && options.authorizeUnauthenticatedRequest
      ? createServer()
      : undefined

  if (options.proxyAuthToken) {
    socksServer.setAuthHandler((conn, accept, deny) => {
      if (
        (conn.username === PROXY_AUTH_USER ||
          conn.username.startsWith(`${PROXY_AUTH_USER}.`)) &&
        conn.password === options.proxyAuthToken
      ) {
        accept()
      } else {
        logForDebugging('SOCKS auth rejected', { level: 'error' })
        deny()
      }
    })
  }

  const { getConfigRevision } = options
  const approvedPayloads = new WeakMap<Duplex, Buffer>()
  const refusalRecorders = new WeakMap<
    Duplex,
    ((info: UnauthenticatedSocksRefusalInfo) => void) | undefined
  >()
  const reportUnauthenticatedRefusal = (
    socket: Duplex,
    info: UnauthenticatedSocksRefusalInfo,
  ): void => {
    if (options.beginUnauthenticatedAttempt) {
      refusalRecorders.get(socket)?.(info)
    } else {
      options.onUnauthenticatedRefused?.(info)
    }
  }
  const validateDestination =
    (
      checkUnauthenticated: boolean,
    ): NonNullable<Socks5Server['rulesetValidator']> =>
    (conn, accept) => {
      const { socket } = conn
      const encodedCommand = encodedCommandFromProxyUser(conn.username)
      if (options.refuseOpaqueTunnels) {
        options.onTunnelRefused?.(
          conn.destPort,
          conn.destAddress,
          encodedCommand,
        )
        socket.end(SOCKS_REPLY_GENERAL_FAILURE, () => socket.destroy())
        return undefined
      }
      return checkDestination(conn, accept, checkUnauthenticated)
    }

  async function checkDestination(
    conn: Parameters<NonNullable<Socks5Server['rulesetValidator']>>[0],
    accept: () => void,
    checkUnauthenticated: boolean,
  ): Promise<boolean> {
    const { socket } = conn
    const encodedCommand = encodedCommandFromProxyUser(conn.username)
    const controller = new AbortController()
    const { signal } = controller
    let payload: Buffer | undefined
    let payloadLength = 0
    const disconnect = () => {
      payload = undefined
      controller.abort()
    }
    const disconnected = () =>
      signal.aborted || socket.destroyed || socket.readableEnded
    // EOF is not emitted while unread payload remains in the paused stream.
    // Drain it into bounded storage until the client is authorized.
    const bufferPayload = () => {
      if (disconnected()) return
      const chunk = socket.read() as Buffer | null
      if (!chunk?.length) return
      if (chunk.length > MAX_PENDING_SOCKS_PAYLOAD_BYTES - payloadLength) {
        disconnect()
        socket.destroy()
        return
      }
      payload ??= Buffer.allocUnsafe(MAX_PENDING_SOCKS_PAYLOAD_BYTES)
      chunk.copy(payload, payloadLength)
      payloadLength += chunk.length
    }
    socket.once('end', disconnect)
    socket.once('error', disconnect)
    socket.once('close', disconnect)
    socket.on('readable', bufferPayload)
    try {
      bufferPayload()
      if (disconnected()) return false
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

      // Keep this recheck in the current CONNECT's validation frame.
      const authorize = checkUnauthenticated
        ? options.authorizeUnauthenticatedRequest
        : undefined
      const recheck = authorize ? await authorize(signal) : undefined
      if (disconnected()) return false
      if (authorize && typeof recheck !== 'function') {
        reportUnauthenticatedRefusal(socket, {
          destinationHost: hostname,
          destinationPort: port,
          reason: 'unauthorized',
        })
        return false
      }

      if (getConfigRevision?.() !== revision) return false

      logForDebugging(`Connection request to ${hostname}:${port}`)

      const allowed = await options.filter(
        port,
        hostname,
        signal,
        encodedCommand,
      )
      if (disconnected()) return false

      if (!allowed) {
        logForDebugging(`Connection blocked to ${hostname}:${port}`, {
          level: 'error',
        })
        return false
      }

      if (getConfigRevision?.() !== revision) return false

      // Scoped policy can also change independently of the runtime config.
      // Recheck it after ordinary authorization (which can await a prompt).
      const approved = !recheck || (await recheck()) === true
      if (disconnected()) return false
      if (!approved) {
        if (checkUnauthenticated) {
          reportUnauthenticatedRefusal(socket, {
            destinationHost: hostname,
            destinationPort: port,
            reason: 'unauthorized',
          })
        }
        return false
      }
      if (getConfigRevision?.() !== revision) return false

      logForDebugging(`Connection allowed to ${hostname}:${port}`)
      // The library awaits returned booleans. Accept synchronously with the
      // final revision check so no update can intervene before dialing.
      if (payload)
        approvedPayloads.set(socket, payload.subarray(0, payloadLength))
      accept()
      // The library resumes after invoking our connection handler. Keep
      // reads paused until the upstream is ready so no bytes flow unpiped.
      socket.pause()
      return true
    } catch (error) {
      if (disconnected()) return false
      logForDebugging(`Error validating connection: ${error}`, {
        level: 'error',
      })
      return false
    } finally {
      socket.off('readable', bufferPayload)
      socket.off('end', disconnect)
      socket.off('error', disconnect)
      socket.off('close', disconnect)
    }
  }

  // Override the default connection handler so we can route through a parent
  // HTTP proxy when one is configured. The default handler does a straight
  // net.connect() which fails when direct egress is blocked.
  const connectDestination: Socks5Server['connectionHandler'] = (
    conn,
    sendStatus,
  ) => {
    const socket = conn.socket
    const payload = approvedPayloads.get(socket)
    approvedPayloads.delete(socket)
    let upstreamRef: Socket | undefined
    socket.on('error', () => upstreamRef?.destroy())
    if (socket.destroyed || socket.readableEnded) return
    const host = canonicalizeHost(conn.destAddress) ?? conn.destAddress
    const port = conn.destPort

    socket.once('close', () => upstreamRef?.destroy())

    // A host with a MITM socket must never reach the network any other way:
    // if that tunnel fails the client gets a failure reply, not the next route.
    const mitmSocketPath = options.getMitmSocketPath?.(host)

    // SOCKS is an opaque TCP tunnel — semantically identical to HTTP CONNECT —
    // so a non-MITM host prefers HTTPS_PROXY if set, regardless of dest port.
    const parentUrl =
      !mitmSocketPath &&
      options.parentProxy &&
      !shouldBypassParentProxy(options.parentProxy, host)
        ? selectParentProxyUrl(options.parentProxy, { isHttps: true })
        : undefined

    let open: Promise<Socket>
    if (mitmSocketPath) {
      logForDebugging(
        `Routing SOCKS CONNECT ${host}:${port} through MITM proxy at ${mitmSocketPath}`,
      )
      open = openConnectTunnel({
        dial: () => connect({ path: mitmSocketPath }),
        readyEvent: 'connect',
        destHost: host,
        destPort: port,
      })
    } else if (parentUrl) {
      open = connectViaParentProxy(parentUrl, host, port)
    } else {
      open = dialDirect(
        host,
        port,
        options.lookupFor?.(port, encodedCommandFromProxyUser(conn.username)),
      )
    }

    open
      .then(upstream => {
        upstreamRef = upstream
        upstream.on('error', () => socket.destroy())
        if (socket.destroyed) {
          upstream.destroy()
          return
        }
        sendStatus('REQUEST_GRANTED')
        upstream.pipe(socket)
        if (payload) upstream.write(payload)
        socket.pipe(upstream)
        upstream.on('close', () => socket.destroy())
      })
      .catch(err => {
        logForDebugging(
          `SOCKS connect to ${host}:${port} failed: ${(err as Error).message}`,
          { level: 'error' },
        )
        if (!socket.destroyed) {
          try {
            sendStatus(
              isResolvedAddressDenied(err)
                ? 'CONNECTION_NOT_ALLOWED'
                : 'HOST_UNREACHABLE',
            )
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
      if (options.beginUnauthenticatedAttempt) {
        refusalRecorders.set(socket, options.beginUnauthenticatedAttempt())
      }
      if (!options.proxyAuthToken) {
        socksServer._handleConnection(socket)
        return
      }
      dispatchSocksGreeting(
        socket,
        socksServer,
        noAuthServer,
        options,
        reportUnauthenticatedRefusal,
      )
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
  noAuth: Socks5Server | undefined,
  options: SocksProxyServerOptions,
  reportUnauthenticatedRefusal: (
    socket: Duplex,
    info: UnauthenticatedSocksRefusalInfo,
  ) => void,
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
    const canAuthenticate = methods.includes(SOCKS_METHOD_USERPASS)
    const canUseScopedAuth = noAuth && methods.includes(SOCKS_METHOD_NO_AUTH)
    const pending = socket.read() as Buffer | null
    if (!canAuthenticate && !canUseScopedAuth && !noAuth) {
      if (pending?.length) socket.unshift(pending)
      refuseUnauthenticated(
        socket,
        options,
        reportUnauthenticatedRefusal,
      ).catch(() => socket.destroy())
      return
    }
    // Restore one buffer including any already received request bytes. The
    // library requeues unread bytes from each data event at the tail.
    socket.unshift(
      Buffer.concat(pending ? [header, methods, pending] : [header, methods]),
    )
    const server =
      canAuthenticate || !canUseScopedAuth ? authenticated : noAuth!
    server._handleConnection(socket)
  }
  socket.once('close', cleanup)
  socket.once('end', cleanup)
  socket.on('readable', readGreeting)
  readGreeting()
}

const SOCKS_METHOD_NO_AUTH = 0x00
const SOCKS_METHOD_USERPASS = 0x02

/**
 * Terminal handler for a SOCKS5 client that cannot authenticate. Completes
 * just enough of the protocol to learn the CONNECT destination, then
 * refuses — there is deliberately no code path here that dials upstream, so
 * an unauthenticated peer can never use the proxy as a relay.
 *
 * For an SSH destination (port 22) the refusal is delivered in-band: a
 * minimal SSH server identification plus a plaintext pre-key-exchange
 * SSH_MSG_DISCONNECT whose description is the policy reason. OpenSSH prints
 * that description verbatim ("Received disconnect from ...: <reason>"), so
 * a git-over-ssh user (or agent) sees WHY instead of an opaque
 * "authentication method negotiation failed". Non-SSH ports get the plain
 * SOCKS "connection not allowed" reply.
 */
async function refuseUnauthenticated(
  socket: Socket,
  options: SocksProxyServerOptions,
  reportUnauthenticatedRefusal: (
    socket: Duplex,
    info: UnauthenticatedSocksRefusalInfo,
  ) => void,
): Promise<void> {
  // Select the no-auth method so the client proceeds to its CONNECT request.
  socket.write(Buffer.from([0x05, SOCKS_METHOD_NO_AUTH]))
  const request = await readSocksConnect(socket)
  if (request === undefined) {
    reportUnauthenticatedRefusal(socket, { reason: 'unauthenticated' })
    socket.destroy()
    return
  }
  const { host, port } = request
  if (!isValidHost(host)) {
    reportUnauthenticatedRefusal(socket, { reason: 'unauthenticated' })
    socket.end(socksReply(0x02))
    return
  }
  reportUnauthenticatedRefusal(socket, {
    destinationHost: host,
    destinationPort: port,
    reason: 'unauthenticated',
  })
  const probe = options.probeUnauthenticated
    ? await options.probeUnauthenticated(port, host)
    : {}
  logForDebugging(
    `SOCKS unauthenticated client refused for ${host}:${port}` +
      (probe.deniedReason !== undefined ? ' (denied by policy)' : ''),
  )
  if (port !== 22) {
    socket.end(socksReply(0x02))
    return
  }
  // The built-in fallback states only what the proxy itself knows. An
  // embedder that wants environment-specific guidance (e.g. "use an
  // https:// remote") should express it as a deny rule with a reason —
  // a `*:22` deniedDomains entry covers every SSH destination.
  const reason =
    probe.deniedReason ??
    'This proxy requires authentication, and this client did not offer an ' +
      'authentication method, so the connection was refused.'
  // SOCKS success (bind address 0.0.0.0:0), then speak SSH.
  socket.write(socksReply(0x00))
  socket.write(Buffer.from('SSH-2.0-policy_refusal\r\n'))
  socket.end(sshDisconnectPacket(reason))
}

/** SOCKS5 reply with the given status and a zero bind address. */
function socksReply(status: number): Buffer {
  return Buffer.from([0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
}

/** Parse the SOCKS5 CONNECT request (after method selection). */
function readSocksConnect(
  socket: Socket,
): Promise<{ host: string; port: number } | undefined> {
  return new Promise(resolve => {
    let buf = Buffer.alloc(0)
    const finish = (value: { host: string; port: number } | undefined) => {
      socket.off('data', onData)
      clearTimeout(timer)
      resolve(value)
    }
    // An unauthenticated peer gets a short leash: if the CONNECT request
    // doesn't arrive promptly, drop the connection.
    const timer = setTimeout(() => finish(undefined), 5000)
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk])
      if (buf.length < 4) return
      if (buf[0] !== 0x05 || buf[1] !== 0x01 /* CONNECT */) {
        finish(undefined)
        return
      }
      const atyp = buf[3]!
      if (atyp === 0x01) {
        if (buf.length < 10) return
        const host = Array.from(buf.subarray(4, 8)).join('.')
        finish({ host, port: buf.readUInt16BE(8) })
      } else if (atyp === 0x03) {
        if (buf.length < 5) return
        const len = buf[4]!
        if (buf.length < 5 + len + 2) return
        finish({
          host: buf.subarray(5, 5 + len).toString('utf8'),
          port: buf.readUInt16BE(5 + len),
        })
      } else if (atyp === 0x04) {
        if (buf.length < 22) return
        const parts: string[] = []
        for (let i = 0; i < 16; i += 2) {
          parts.push(buf.readUInt16BE(4 + i).toString(16))
        }
        finish({ host: parts.join(':'), port: buf.readUInt16BE(20) })
      } else {
        finish(undefined)
      }
    }
    socket.on('data', onData)
    // readSocksGreeting explicitly pause()d the socket; an explicit pause is
    // NOT lifted by attaching a 'data' listener, so resume by hand.
    socket.resume()
    socket.once('error', () => finish(undefined))
    socket.once('close', () => finish(undefined))
  })
}

/**
 * A plaintext SSH_MSG_DISCONNECT, legal before key exchange (RFC 4253:
 * SSH_MSG_DISCONNECT may be sent at any time; pre-NEWKEYS packets carry no
 * MAC and no encryption). reason code 1 = HOST_NOT_ALLOWED_TO_CONNECT.
 * The description is what OpenSSH prints; collapse control characters so a
 * configured reason can't fabricate extra log lines, and cap the length.
 */
function sshDisconnectPacket(description: string): Buffer {
  const text = description
    // eslint-disable-next-line no-control-regex -- stripping control chars is the point
    .replace(/[\x00-\x1f\x7f-\x9f]+/g, ' ')
    .slice(0, 1000)
  const desc = Buffer.from(text, 'utf8')
  const lang = Buffer.alloc(0)
  const payload = Buffer.concat([
    Buffer.from([0x01]), // SSH_MSG_DISCONNECT
    uint32(1), // SSH_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT
    uint32(desc.length),
    desc,
    uint32(lang.length),
    lang,
  ])
  // packet_length = padding_length byte + payload + padding;
  // (4 + packet_length) must be a multiple of 8, padding >= 4.
  let padding = 8 - ((4 + 1 + payload.length) % 8)
  if (padding < 4) padding += 8
  const packet = Buffer.concat([
    uint32(1 + payload.length + padding),
    Buffer.from([padding]),
    payload,
    Buffer.alloc(padding),
  ])
  return packet
}

function uint32(n: number): Buffer {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n, 0)
  return b
}
