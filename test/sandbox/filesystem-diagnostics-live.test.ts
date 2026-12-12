import { expect, test } from 'bun:test'
import { spawn, type ChildProcess } from 'node:child_process'
import { performance } from 'node:perf_hooks'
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
  // The combined sandbox has bridge descendants. Do not make the fault
  // case's completion depend on when those descendants close output pipes.
  const capture = fault
    ? mkdtempSync(join(tmpdir(), 'srt-diag-output-'))
    : undefined
  const outputPaths = capture
    ? ([join(capture, 'stdout'), join(capture, 'stderr')] as const)
    : undefined
  // The trusted outer shell owns opening and inheriting these descriptors;
  // the harness never passes raw descriptor numbers to child_process.
  const shellArgs = outputPaths
    ? [
        '-c',
        `exec >"$1" 2>"$2"\nexec ${wrapped.command}`,
        'srt-live-test',
        ...outputPaths,
      ]
    : ['-c', `exec ${wrapped.command}`]
  let child: ChildProcess | undefined
  let watchdog: ReturnType<typeof setTimeout> | undefined
  let reportDropped = false
  let reportTranscript = ''
  let phase = 'preparing launcher'
  const transfers = new Set<string>()
  const started = performance.now()
  function capturedOutput() {
    return {
      stdout: outputPaths ? readFileSync(outputPaths[0], 'utf8') : '',
      stderr: outputPaths ? readFileSync(outputPaths[1], 'utf8') : '',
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
    for (const path of outputPaths ?? [])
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
      // A fault helper's output goes to files, and finish() bounds report
      // draining independently. Wait for the actual launcher's exit, not
      // for close events on auxiliary descriptors owned by descendants.
      subprocess.once(fault ? 'exit' : 'close', resolve)
      if (fault)
        watchdog = setTimeout(
          () => reject(new Error('launcher did not exit within 8s')),
          8_000,
        )
    })
    if (data) {
      const stream = subprocess.stdio.at(3)
      if (!stream || !('writable' in stream))
        throw new Error('Missing workload pipe')
      stream.on('error', error =>
        transfers.add(`workload pipe error: ${error.message}`),
      )
      if (fault)
        stream.once('finish', () => transfers.add('workload pipe flushed'))
      stream.end(data)
    }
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
      const helper = subprocess.stdio.at(report.helperFd)
      if (!helper || !('writable' in helper))
        throw new Error('Missing helper pipe')
      helper.on('error', error =>
        transfers.add(`helper pipe error: ${error.message}`),
      )
      if (fault)
        helper.once('finish', () => transfers.add('helper pipe flushed'))
      if (faultHelper) helper.end(faultHelper)
      else report.writeHelper(helper)
    }
    phase = 'waiting for launcher exit'
    const code = await exited
    phase = `draining report after launcher exit (${code})`
    return {
      code,
      entries: await wrapped.diagnostics?.finish(),
      reportTrace: reportTrace(),
      reportDropped,
      ...capturedOutput(),
      elapsedMs: performance.now() - started,
    }
  } catch (error) {
    if (!fault) throw error
    let detail: string
    try {
      const { stdout, stderr } = capturedOutput()
      detail = `stdout=${JSON.stringify(stdout.slice(-2048))}; stderr=${JSON.stringify(stderr.slice(-2048))}`
    } catch (captureError) {
      detail = `output unavailable: ${captureError}`
    }
    throw new Error(
      `observer fault ${fault}: ${error} (${phase}; ${[...transfers].join(', ') || 'no pipe completion'}; ${detail})`,
      { cause: error },
    )
  } finally {
    clearTimeout(watchdog)
    if (child && child.exitCode === null && child.signalCode === null)
      child.kill('SIGKILL')
    child?.stdio.forEach(stream => stream?.destroy())
    wrapped.diagnostics?.cancel()
    if (capture) {
      try {
        rmSync(capture, { recursive: true, force: true })
      } catch (error) {
        console.error('observer fixture output cleanup:', error)
      }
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
  test.skipIf(!enabled || process.platform !== 'linux')(
    `live Linux trusted diagnostics (network=${network}) preserve policy and isolate identical commands`,
    async () => {
      expect(
        readFileSync('/proc/self/status', 'utf8'),
        'the native positive gate requires inherited seccomp mode 0; use a capable host without modifying its filters',
      ).toMatch(/^Seccomp:\s+0$/m)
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
      let wrappedCount = 0
      try {
        if (network)
          await manager.initialize({
            network: { allowedDomains: ['example.com'], deniedDomains: [] },
            filesystem,
          })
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
        expect(baselineResult.code, 'ordinary trusted Linux launch').toBe(31)

        const running: Array<ReturnType<typeof run>> = []
        for (const dir of dirs) {
          const wrapped = await wrap(command)
          wrappedCount++
          expect(wrapped.linuxReport?.fd).toBe(4)
          expect(wrapped.linuxReport?.helperFd).toBe(5)
          running.push(run(wrapped, dir, launch, { traceReport: true }))
        }
        const results = await Promise.all(running)
        for (const [index, result] of results.entries()) {
          const path = join(dirs[index]!, 'target')
          expect(existsSync(path)).toBe(false)
          const phase = `production Linux diagnostics (network=${network}, cwd=${dirs[index]}): wire=${JSON.stringify(result.reportTrace)}`
          expect(result.code, phase).toBe(31)
          expect(result.entries, phase).toContainEqual({
            path,
            access: 'write',
            quality: 'possible-blocked-write',
          })
          expect(result.entries!.map(entry => entry.path)).not.toContain(
            join(dirs[1 - index]!, 'target'),
          )
        }
        const disconnected = await wrap(`/bin/sleep 0.5; ${command}`)
        wrappedCount++
        const afterDisconnect = await run(disconnected, dirs[0]!, launch, {
          reportMode: 'disconnect',
        })
        expect(afterDisconnect.reportDropped).toBe(true)
        expect(afterDisconnect.code).toBe(31)
        const missing = await wrap(command)
        wrappedCount++
        const withoutReport = await run(missing, dirs[0]!, launch, {
          reportMode: 'missing',
        })
        expect(withoutReport.code).toBe(31)
        expect(withoutReport.entries).toEqual([])
        expect(missing.diagnostics.availability).toBe('unavailable')
        const inherited = await wrap(command)
        wrappedCount++
        const underSeccomp = await run(inherited, dirs[0]!, launch, {
          inheritedSeccomp: true,
        })
        expect(underSeccomp.code).toBe(31)
        expect(underSeccomp.entries).toEqual([])
        expect(inherited.diagnostics.availability).toBe('unavailable')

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
            expect(fallback.stderr).toContain(
              fault === 'reject'
                ? 'test: rejected observer probe reply'
                : 'test: observer probe reply interrupted',
            )
            expect(
              fallback.code,
              `confined fallback before watchdog (${fault})`,
            ).toBe(31)
            expect(fallback.elapsedMs).toBeLessThan(8_000)
            expect(fallback.entries).toEqual([])
            expect(failedProbe.diagnostics.availability).toBe('unavailable')
            expect(readFileSync(marker, 'utf8')).toBe('once\n')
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
          expect(teardown.stderr).toContain(
            'test: rejected committed observer reply',
          )
          expect(teardown.code, 'fatal teardown before watchdog').toBe(125)
          expect(teardown.elapsedMs).toBeLessThan(8_000)
          expect(teardown.stdout).toBe('entered\n')
        }
        expect(existsSync(join(dirs[0]!, 'target'))).toBe(false)
      } finally {
        while (wrappedCount-- > 0) manager.cleanupAfterCommand()
        await manager.reset()
        rmSync(root, { recursive: true, force: true })
        rmSync(output, { recursive: true, force: true })
      }
    },
    20_000,
  )
}

for (const network of [false, true]) {
  test.skipIf(!enabled || process.platform !== 'darwin')(
    `live macOS diagnostics (network=${network}) attribute Seatbelt denials to identical commands`,
    async () => {
      const manager = runtime!.createSandboxManager()
      const root = realpathSync(mkdtempSync(join(tmpdir(), 'srt-diag-macos-')))
      const dirs = ['a', 'b'].map(name => join(root, name))
      dirs.forEach(dir => mkdirSync(dir))
      const filesystem = { allowWrite: [], denyWrite: [root], denyRead: [] }
      const command =
        '/bin/sleep 0.5; ( : > target ) 2>/dev/null && exit 47; /bin/sleep 0.5; exit 31'
      try {
        if (network)
          await manager.initialize({
            network: { allowedDomains: ['example.com'], deniedDomains: [] },
            filesystem,
          })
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
          expect(existsSync(path)).toBe(false)
          expect(result.code).toBe(31)
          expect(result.entries).toContainEqual({
            path,
            access: 'write',
            quality: 'kernel-denial',
          })
          expect(result.entries!.map(entry => entry.path)).not.toContain(
            join(dirs[1 - index]!, 'target'),
          )
        }
      } finally {
        await manager.reset()
        rmSync(root, { recursive: true, force: true })
      }
    },
    20_000,
  )
}
