import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import { spawn, type ChildProcess } from 'node:child_process'
import { createServer } from 'node:net'
import { performance } from 'node:perf_hooks'
import type { Writable } from 'node:stream'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type * as Runtime from '../../src/index.js'
import type { SandboxCommandWithDiagnostics } from '../../src/index.js'

const enabled = process.env.SRT_VERIFY_FILESYSTEM_DIAGNOSTICS === '1'
const runtime: typeof Runtime | undefined = enabled
  ? await import(
      process.env.SRT_FILESYSTEM_DIAGNOSTICS_PACKAGE ?? '../../dist/index.js'
    )
  : undefined

function assertDiagnosticPath(
  entries: readonly Runtime.SandboxDiagnostic[] | undefined,
  path: string,
  quality: Runtime.FilesystemDiagnostic['quality'],
  phase = 'live filesystem diagnostics',
) {
  const expected = { resource: 'filesystem', path, access: 'write', quality }
  assert.ok(
    entries?.some(entry => isDeepStrictEqual(entry, expected)),
    `${phase}: expected ${JSON.stringify(expected)} in ${JSON.stringify(entries)}`,
  )
}

async function within<T>(
  work: Promise<T>,
  ms: number,
  phase: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`${phase} exceeded ${ms}ms`)),
          ms,
        )
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

async function resetFixture(
  reset: () => Promise<void>,
  paths: string[],
  failed: boolean,
) {
  try {
    await within(reset(), 3_000, 'manager reset')
  } catch (error) {
    if (!failed) throw error
    console.error('diagnostics fixture reset:', error)
  } finally {
    for (const path of paths) {
      try {
        rmSync(path, { recursive: true, force: true })
      } catch (error) {
        console.error('diagnostics fixture directory cleanup:', error)
      }
    }
  }
}

async function run(
  wrapped: Pick<SandboxCommandWithDiagnostics, 'command' | 'linuxReport'> &
    Partial<Pick<SandboxCommandWithDiagnostics, 'diagnostics'>>,
  cwd: string,
  launch?: ReturnType<typeof Runtime.createTrustedLinuxSandboxManager>,
  options: {
    reportMode?: 'disconnect' | 'missing'
    observerFault?: 'reject' | 'deadline' | 'committed'
    inheritedSeccomp?: boolean
    traceReport?: boolean
  } = {},
) {
  const data = launch?.takeWorkloadData()
  const report = wrapped.linuxReport
  const shell = launch?.shell ?? '/bin/sh'
  const fault = options.observerFault
  // Bridge descendants can outlive the launcher or retain output handles.
  // Capture in files opened by the trusted shell, without passing host FDs.
  const capture = mkdtempSync(join(tmpdir(), 'srt-diag-output-'))
  const outputPaths = [
    join(capture, 'stdout'),
    join(capture, 'stderr'),
  ] as const
  const shellArgs = [
    '-c',
    `exec >"$1" 2>"$2"\nexec ${wrapped.command}`,
    'srt-live-test',
    ...outputPaths,
  ]
  let child: ChildProcess | undefined
  let reportDropped = false
  let reportTranscript = ''
  let phase = 'preparing launcher'
  const transfers = new Set<string>()
  const started = performance.now()
  function capturedOutput() {
    return {
      stdout: readFileSync(outputPaths[0], 'utf8'),
      stderr: readFileSync(outputPaths[1], 'utf8'),
    }
  }
  function reportTrace() {
    if (!options.traceReport) return undefined
    let ready = false
    let malformed = 0
    const paths: string[] = []
    for (const line of reportTranscript.split('\n')) {
      if (!line) continue
      try {
        const record = JSON.parse(line)
        if (record?.ready === true) ready = true
        else if (typeof record?.path === 'string') paths.push(record.path)
        else malformed++
      } catch {
        malformed++
      }
    }
    return {
      ready,
      paths,
      malformed,
      truncated: reportTranscript.length === 4096,
    }
  }
  try {
    for (const path of outputPaths)
      writeFileSync(path, '', { flag: 'wx', mode: 0o600 })
    // The source gate alone substitutes a linked fault fixture. Load it
    // before spawning so a missing fixture cannot leave a child behind.
    const faultHelper =
      fault && report
        ? readFileSync(
            new URL(
              `../../vendor/seccomp/${process.arch}/observer-readiness-test-${fault}`,
              import.meta.url,
            ),
          )
        : undefined
    const subprocess = spawn(
      options.inheritedSeccomp ? '/usr/bin/python3' : shell,
      options.inheritedSeccomp
        ? ['-B', '-c', inheritSeccomp, shell, ...shellArgs]
        : shellArgs,
      {
        cwd,
        env: launch?.env,
        stdio: [
          'ignore',
          'ignore',
          'inherit',
          ...(data ? ['pipe' as const] : []),
          ...(report
            ? [
                options.reportMode === 'missing'
                  ? ('ignore' as const)
                  : ('pipe' as const),
                'pipe' as const,
              ]
            : []),
        ],
      },
    )
    child = subprocess
    const exited = new Promise<number | null>((resolve, reject) => {
      subprocess.once('error', reject)
      subprocess.once('exit', resolve)
    })
    // A spawn error can arrive while private writes are being flushed.
    void exited.catch(() => {})
    const privateTransfers: Promise<void>[] = []
    function transfer(
      fd: number,
      label: string,
      write: (sink: Writable) => void,
    ) {
      const stream = subprocess.stdio.at(fd)
      privateTransfers.push(
        new Promise<void>((resolve, reject) => {
          if (!stream || !('writable' in stream)) {
            reject(new Error(`missing ${label} pipe`))
            return
          }
          stream.on('error', error => {
            transfers.add(`${label} pipe error: ${error.message}`)
            reject(error)
          })
          stream.once('close', () =>
            reject(new Error(`${label} pipe closed before flush`)),
          )
          stream.once('finish', () => {
            transfers.add(`${label} pipe flushed`)
            resolve()
          })
          write(stream)
        }),
      )
    }
    if (data) transfer(3, 'workload', sink => sink.end(data))
    if (report) {
      const stream = subprocess.stdio[report.fd]
      if (stream && 'readable' in stream) {
        report.attach(stream)
        if (options.traceReport)
          stream.on('data', chunk => {
            if (reportTranscript.length >= 4096) return
            reportTranscript = (reportTranscript + String(chunk)).slice(0, 4096)
          })
        if (options.reportMode === 'disconnect') {
          stream.once('data', () => {
            reportDropped = true
            stream.destroy()
          })
        }
      }
      transfer(report.helperFd, 'helper', sink => {
        if (faultHelper) sink.end(faultHelper)
        else report.writeHelper(sink)
      })
    }
    phase = 'flushing private transfers'
    await within(Promise.all(privateTransfers), 4_000, 'private transfer')
    phase = 'waiting for launcher exit'
    const code = await within(
      exited,
      Math.max(0, 8_000 - (performance.now() - started)),
      'launcher exit',
    )
    phase = `draining report after launcher exit (${code})`
    const entries = wrapped.diagnostics
      ? await within(wrapped.diagnostics.finish(), 1_000, 'report drain')
      : undefined
    return {
      code,
      entries,
      reportTrace: reportTrace(),
      reportDropped,
      ...capturedOutput(),
      elapsedMs: performance.now() - started,
    }
  } catch (error) {
    let detail: string
    try {
      const { stdout, stderr } = capturedOutput()
      detail = `stdout=${JSON.stringify(stdout.slice(-2048))}; stderr=${JSON.stringify(stderr.slice(-2048))}`
    } catch (captureError) {
      detail = `output unavailable: ${captureError}`
    }
    const invocation = fault
      ? `observer fault ${fault}`
      : options.inheritedSeccomp
        ? 'inherited seccomp fallback'
        : (options.reportMode ??
          (report ? 'diagnostic launch' : 'ordinary launch'))
    throw new Error(
      `${invocation} in ${cwd}: ${error} (${phase}; ${[...transfers].join(', ') || 'no private transfer completion'}; wire=${JSON.stringify(reportTrace())}; ${detail})`,
      { cause: error },
    )
  } finally {
    if (child && child.exitCode === null && child.signalCode === null)
      child.kill('SIGKILL')
    child?.stdio.forEach(stream => stream?.destroy())
    wrapped.diagnostics?.cancel()
    try {
      rmSync(capture, { recursive: true, force: true })
    } catch (error) {
      console.error('diagnostics fixture output cleanup:', error)
    }
  }
}

// A harmless existing seccomp filter is enough to make observation ineligible.
// Stacking this allow-only fixture does not remove any inherited restriction.
const inheritSeccomp = `
import ctypes as c, os, sys
class Filter(c.Structure):
    _fields_ = [("code", c.c_ushort), ("jt", c.c_ubyte), ("jf", c.c_ubyte), ("k", c.c_uint)]
class Prog(c.Structure):
    _fields_ = [("len", c.c_ushort), ("filter", c.POINTER(Filter))]
libc = c.CDLL(None, use_errno=True)
prog = Prog(1, c.pointer(Filter(6, 0, 0, 0x7fff0000)))
for result in (libc.prctl(38, 1, 0, 0, 0), libc.prctl(22, 2, c.byref(prog), 0, 0)):
    if result != 0: raise OSError(c.get_errno(), "could not install test seccomp filter")
os.execv(sys.argv[1], sys.argv[1:])
`

// The exit sentinel requires a denial from the actual target syscall, not
// just a nonzero shell redirection. The absolute checkpoint is diagnostic:
// if it arrives but the relative target does not, inspect cwd resolution.
const deniedWriteProbe = `
import errno, os

def expect_denied(path, unexpected_success, unexpected_error):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as e:
        if e.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            raise SystemExit(unexpected_error) from e
    else:
        os.close(fd)
        raise SystemExit(unexpected_success)

expect_denied("target", 47, 50)
expect_denied(os.path.join(os.getcwd(), "absolute-checkpoint"), 51, 52)
raise SystemExit(31)
`

for (const network of [false, true]) {
  void test(
    `live Linux trusted diagnostics (network=${network}) preserve policy and isolate identical commands`,
    { skip: !enabled || process.platform !== 'linux', timeout: 20_000 },
    async () => {
      assert.match(
        readFileSync('/proc/self/status', 'utf8'),
        /^Seccomp:\s+0$/m,
        'the native positive gate requires inherited seccomp mode 0; use a capable host without modifying its filters',
      )
      const launch = runtime!.createTrustedLinuxSandboxManager()
      const { manager } = launch
      const root = realpathSync(mkdtempSync(join(tmpdir(), 'srt-diag-linux-')))
      const dirs = ['a', 'b'].map(name => join(root, name))
      dirs.forEach(dir => mkdirSync(dir))
      const output = realpathSync(
        mkdtempSync(join(tmpdir(), 'srt-diag-output-')),
      )
      const filesystem = {
        allowWrite: [output],
        denyWrite: [root],
        denyRead: [],
      }
      // The report FD must not be inherited. Unix socket creation is allowed
      // only in filesystem-only mode, while both deny writes to the fixture.
      const socketProbe = `/usr/bin/python3 -B -c 'import socket; socket.socket(socket.AF_UNIX)' >/dev/null 2>&1`
      const bridgeProbe = network
        ? `/usr/bin/python3 -B -c 'import socket, time
for attempt in range(20):
    try:
        with socket.create_connection(("127.0.0.1", 3128), 0.1): break
    except OSError: time.sleep(0.05)
else: raise SystemExit(48)' || exit 48; `
        : ''
      const command = `test ! -e /proc/self/fd/4 && test ! -e /proc/self/fd/5 || exit 45; ${network ? '!' : ''} ${socketProbe} || exit 46; ${bridgeProbe}exec /usr/bin/python3 -B -c '${deniedWriteProbe}'`
      const wrap = (text: string) =>
        network
          ? manager.wrapWithSandboxDiagnostics(text, '/bin/sh')
          : manager.wrapWithFilesystemOnlyDiagnostics(
              text,
              '/bin/sh',
              filesystem,
            )
      let failed = false
      let wrappedCount = 0
      try {
        if (network)
          await within(
            manager.initialize({
              network: { allowedDomains: ['example.com'], deniedDomains: [] },
              filesystem,
            }),
            4_000,
            'manager initialization',
          )
        // A namespace failure before this exit sentinel is not specific to
        // the diagnostics helper. Keep the confinement checks below separate.
        const baseline = await (network
          ? manager.wrapWithSandbox(command, '/bin/sh')
          : manager.wrapWithFilesystemOnly(command, '/bin/sh', filesystem))
        wrappedCount++
        const baselineResult = await run(
          { command: baseline },
          dirs[0]!,
          launch,
        )
        assert.equal(baselineResult.code, 31, 'ordinary trusted Linux launch')

        const running: Array<ReturnType<typeof run>> = []
        for (const dir of dirs) {
          const wrapped = await wrap(command)
          wrappedCount++
          assert.equal(wrapped.linuxReport?.fd, 4)
          assert.equal(wrapped.linuxReport?.helperFd, 5)
          running.push(run(wrapped, dir, launch, { traceReport: true }))
        }
        const results = (await Promise.allSettled(running)).map(result => {
          if (result.status === 'rejected') throw result.reason
          return result.value
        })
        for (const [index, result] of results.entries()) {
          const path = join(dirs[index]!, 'target')
          assert.equal(existsSync(path), false)
          const phase = `production Linux diagnostics (network=${network}, cwd=${dirs[index]}): wire=${JSON.stringify(result.reportTrace)}`
          assert.equal(result.code, 31, phase)
          assertDiagnosticPath(
            result.entries,
            path,
            'possible-blocked-write',
            phase,
          )
          assert.ok(
            !result.entries!.some(
              entry =>
                entry.resource === 'filesystem' &&
                entry.path === join(dirs[1 - index]!, 'target'),
            ),
            `cross-invocation report: ${phase}`,
          )
          if (network) {
            assert.ok(
              result.entries!.some(
                entry =>
                  entry.resource === 'unixSockets' &&
                  entry.quality === 'possible-blocked-unix-socket',
              ),
              `expected Linux fuzzy unixSockets denial: ${phase}`,
            )
          } else {
            assert.ok(
              !result.entries!.some(entry => entry.resource === 'unixSockets'),
              `unexpected unixSockets denial in filesystem-only mode: ${phase}`,
            )
          }
        }
        const assertOsDiagnosticsUnavailable = (diagnostics: {
          readonly availability: string
          readonly capabilities: {
            filesystem: string
            unixSockets: string
            unauthenticatedSocksProxy: string
          }
        }) => {
          assert.deepEqual(diagnostics.capabilities, {
            filesystem: 'none',
            unixSockets: 'none',
            unauthenticatedSocksProxy: network ? 'exact' : 'none',
          })
          assert.equal(
            diagnostics.availability,
            network ? 'enabled' : 'unavailable',
          )
        }
        const disconnected = await wrap(`/bin/sleep 0.5; ${command}`)
        wrappedCount++
        const afterDisconnect = await run(disconnected, dirs[0]!, launch, {
          reportMode: 'disconnect',
        })
        assert.equal(afterDisconnect.reportDropped, true)
        assert.equal(afterDisconnect.code, 31)
        const missing = await wrap(command)
        wrappedCount++
        const withoutReport = await run(missing, dirs[0]!, launch, {
          reportMode: 'missing',
        })
        assert.equal(withoutReport.code, 31)
        assert.deepEqual(withoutReport.entries, [])
        assertOsDiagnosticsUnavailable(missing.diagnostics)
        const inherited = await wrap(command)
        wrappedCount++
        const underSeccomp = await run(inherited, dirs[0]!, launch, {
          inheritedSeccomp: true,
        })
        assert.equal(underSeccomp.code, 31)
        assert.deepEqual(underSeccomp.entries, [])
        assertOsDiagnosticsUnavailable(inherited.diagnostics)

        if (process.env.SRT_VERIFY_LINUX_OBSERVER_READINESS_FAILURE === '1') {
          for (const fault of ['reject', 'deadline'] as const) {
            const marker = join(output, `execution-count-${fault}`)
            const failedProbe = await wrap(
              `printf 'test: fallback workload entered\\n'; printf 'once\\n' >> '${marker}' || exit 49; ${command}`,
            )
            wrappedCount++
            const fallback = await run(failedProbe, dirs[0]!, launch, {
              observerFault: fault,
            })
            assert.match(
              fallback.stderr,
              fault === 'reject'
                ? /test: rejected observer probe reply/
                : /test: observer probe reply interrupted/,
            )
            assert.equal(
              fallback.code,
              31,
              `confined fallback before watchdog (${fault})`,
            )
            assert.ok(
              fallback.elapsedMs < 8_000,
              'fixture completed before watchdog',
            )
            assert.deepEqual(fallback.entries, [])
            assertOsDiagnosticsUnavailable(failedProbe.diagnostics)
            assert.equal(readFileSync(marker, 'utf8'), 'once\n')
          }

          // stdout is inherited by the candidate, so this marker proves the
          // workload entered once without causing a notification itself.
          const failedResponder = await wrap(
            `printf 'entered\\n'; ( : > target ); printf 'resumed\\n'; exit 31`,
          )
          wrappedCount++
          const teardown = await run(failedResponder, dirs[0]!, launch, {
            observerFault: 'committed',
          })
          assert.match(
            teardown.stderr,
            /test: rejected committed observer reply/,
          )
          assert.equal(teardown.code, 125, 'fatal teardown before watchdog')
          assert.ok(
            teardown.elapsedMs < 8_000,
            'fixture completed before watchdog',
          )
          assert.equal(teardown.stdout, 'entered\n')
        }
        assert.equal(existsSync(join(dirs[0]!, 'target')), false)
      } catch (error) {
        failed = true
        throw error
      } finally {
        while (wrappedCount-- > 0) manager.cleanupAfterCommand()
        await resetFixture(() => manager.reset(), [root, output], failed)
      }
    },
  )
}

for (const network of [false, true]) {
  void test(
    `live macOS diagnostics (network=${network}) attribute Seatbelt denials to identical commands`,
    { skip: !enabled || process.platform !== 'darwin', timeout: 20_000 },
    async () => {
      const manager = runtime!.createSandboxManager()
      const root = realpathSync(mkdtempSync(join(tmpdir(), 'srt-diag-macos-')))
      const dirs = ['a', 'b'].map(name => join(root, name))
      dirs.forEach(dir => mkdirSync(dir))
      const filesystem = { allowWrite: [], denyWrite: [root], denyRead: [] }
      const command =
        '/bin/sleep 0.5; ( : > target ) 2>/dev/null && exit 47; /bin/sleep 0.5; exit 31'
      let failed = false
      try {
        if (network)
          await within(
            manager.initialize({
              network: { allowedDomains: ['example.com'], deniedDomains: [] },
              filesystem,
            }),
            4_000,
            'manager initialization',
          )
        const results = await Promise.all(
          dirs.map(async dir =>
            run(
              network
                ? await manager.wrapWithSandboxDiagnostics(command, '/bin/sh')
                : await manager.wrapWithFilesystemOnlyDiagnostics(
                    command,
                    '/bin/sh',
                    filesystem,
                  ),
              dir,
            ),
          ),
        )
        for (const [index, result] of results.entries()) {
          const path = join(dirs[index]!, 'target')
          assert.equal(existsSync(path), false)
          assert.equal(result.code, 31)
          assertDiagnosticPath(result.entries, path, 'kernel-denial')
          assert.ok(
            !result.entries!.some(
              entry =>
                entry.resource === 'filesystem' &&
                entry.path === join(dirs[1 - index]!, 'target'),
            ),
            `cross-invocation report for ${path}`,
          )
        }
      } catch (error) {
        failed = true
        throw error
      } finally {
        await resetFixture(() => manager.reset(), [root], failed)
      }
    },
  )
}

void test(
  'live macOS diagnostics report exact/fuzzy unixSockets and exact unauthenticatedSocksProxy',
  { skip: !enabled || process.platform !== 'darwin', timeout: 20_000 },
  async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'srt-diag-mac-ext-')))
    const blockedSock = join(root, 'blocked.sock')
    const bindDir = join(root, 'bind')
    mkdirSync(bindDir)
    const blockedBindSock = join(bindDir, 'listen.sock')
    const allowedSock = join(root, 'other.sock')
    const server = createServer()
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(blockedSock, () => resolve())
    })
    const filesystem = { allowWrite: [bindDir], denyWrite: [], denyRead: [] }

    try {
      // 1. Exact unixSockets connect + bind denials + exact unauthenticatedSocksProxy denial
      const exactManager = runtime!.createSandboxManager()
      let failed = false
      try {
        await within(
          exactManager.initialize({
            network: {
              allowedDomains: ['example.com'],
              deniedDomains: [],
              allowUnixSocketPaths: [allowedSock],
            },
            filesystem,
          }),
          4_000,
          'exact manager initialization',
        )
        const socksPort = exactManager.getSocksProxyPort()!
        const script = [
          '/bin/sleep 0.5',
          "/usr/bin/python3 -B -c 'import socket",
          's = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)',
          `try: s.connect(${JSON.stringify(blockedSock)})`,
          'except OSError: pass',
          's.close()',
          'b = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)',
          `try: b.bind(${JSON.stringify(blockedBindSock)})`,
          'except OSError: pass',
          'b.close()',
          `t = socket.create_connection(("127.0.0.1", ${socksPort}), timeout=2)`,
          't.sendall(b"\\x05\\x01\\x00")',
          'if t.recv(2) == b"\\x05\\x00":',
          '    host = b"example.com"',
          '    t.sendall(b"\\x05\\x01\\x00\\x03" + bytes([len(host)]) + host + (443).to_bytes(2, "big"))',
          '    t.recv(10)',
          "t.close()'",
          '/bin/sleep 0.5',
        ].join('\n')
        const wrapped = await exactManager.wrapWithSandboxDiagnostics(
          script,
          '/bin/sh',
        )
        assert.deepEqual(wrapped.diagnostics.capabilities, {
          filesystem: 'exact',
          unixSockets: 'exact',
          unauthenticatedSocksProxy: 'exact',
        })
        const result = await run(wrapped, root)
        assert.equal(result.code, 0)
        assert.ok(
          result.entries?.some(entry =>
            isDeepStrictEqual(entry, {
              resource: 'unixSockets',
              path: blockedSock,
              access: 'connect',
              quality: 'kernel-denial',
            }),
          ),
          `expected exact unixSockets connect denial in ${JSON.stringify(result.entries)}`,
        )
        assert.ok(
          result.entries?.some(entry =>
            isDeepStrictEqual(entry, {
              resource: 'unixSockets',
              path: blockedBindSock,
              access: 'bind',
              quality: 'kernel-denial',
            }),
          ),
          `expected exact unixSockets bind denial in ${JSON.stringify(result.entries)}`,
        )
        assert.ok(
          result.entries?.some(entry =>
            isDeepStrictEqual(entry, {
              resource: 'unauthenticatedSocksProxy',
              endpoint: `127.0.0.1:${socksPort}`,
              quality: 'proxy-denial',
              destinationHost: 'example.com',
              destinationPort: 443,
            }),
          ),
          `expected exact unauthenticatedSocksProxy denial in ${JSON.stringify(result.entries)}`,
        )
      } catch (error) {
        failed = true
        throw error
      } finally {
        await resetFixture(() => exactManager.reset(), [], failed)
      }

      // 2. Empty unixSockets allowlist: emits fuzzy system-socket on macOS 15+ or exact connect denial on older macOS
      const fuzzyManager = runtime!.createSandboxManager()
      failed = false
      try {
        await within(
          fuzzyManager.initialize({
            network: {
              allowedDomains: ['example.com'],
              deniedDomains: [],
            },
            filesystem,
          }),
          4_000,
          'fuzzy manager initialization',
        )
        const script = [
          '/bin/sleep 0.5',
          "/usr/bin/python3 -B -c 'import socket",
          'try:',
          '    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)',
          `    s.connect(${JSON.stringify(blockedSock)})`,
          '    s.close()',
          "except OSError: pass'",
          '/bin/sleep 0.5',
        ].join('\n')
        const wrapped = await fuzzyManager.wrapWithSandboxDiagnostics(
          script,
          '/bin/sh',
        )
        assert.deepEqual(wrapped.diagnostics.capabilities, {
          filesystem: 'exact',
          unixSockets: 'fuzzy',
          unauthenticatedSocksProxy: 'exact',
        })
        const result = await run(wrapped, root)
        assert.equal(result.code, 0)
        assert.ok(
          result.entries?.some(
            entry =>
              isDeepStrictEqual(entry, {
                resource: 'unixSockets',
                quality: 'possible-blocked-unix-socket',
              }) ||
              isDeepStrictEqual(entry, {
                resource: 'unixSockets',
                path: blockedSock,
                access: 'connect',
                quality: 'kernel-denial',
              }),
          ),
          `expected unixSockets denial in ${JSON.stringify(result.entries)}`,
        )
      } catch (error) {
        failed = true
        throw error
      } finally {
        await resetFixture(() => fuzzyManager.reset(), [], failed)
      }
    } finally {
      server.close()
      rmSync(root, { recursive: true, force: true })
    }
  },
)
