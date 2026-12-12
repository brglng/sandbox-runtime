import { expect, test } from 'bun:test'
import { spawn } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createSandboxManager,
  type SandboxCommandWithDiagnostics,
} from '../../src/index.js'
import { createTrustedLinuxDiagnosticsFixture } from './fixtures/linux-filesystem-diagnostics.js'

const enabled = process.env.SRT_VERIFY_FILESYSTEM_DIAGNOSTICS === '1'

async function run(
  wrapped: SandboxCommandWithDiagnostics,
  cwd: string,
  launch?: ReturnType<typeof createTrustedLinuxDiagnosticsFixture>,
  dropReport = false,
) {
  const data = launch?.takeWorkloadData()
  const report = wrapped.linuxReport
  const child = spawn(
    launch?.shell ?? '/bin/sh',
    ['-c', `exec ${wrapped.command}`],
    {
      cwd,
      env: launch?.env,
      stdio: [
        'ignore',
        'ignore',
        'inherit',
        ...(data ? ['pipe' as const] : []),
        ...(report ? ['pipe' as const, 'pipe' as const] : []),
      ],
    },
  )
  let reportDropped = false
  try {
    if (data) {
      child.stdio[3]!.on('error', () => {})
      child.stdio[3]!.end(data)
    }
    if (report) {
      const stream = child.stdio[report.fd]!
      report.attach(stream)
      if (dropReport) {
        stream.once('data', () => {
          reportDropped = true
          stream.destroy()
        })
      }
      const helper = child.stdio[report.helperFd]!
      helper.on('error', () => {})
      report.writeHelper(helper)
    }
    const code = await new Promise<number | null>((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    return { code, entries: await wrapped.diagnostics.finish(), reportDropped }
  } finally {
    wrapped.diagnostics.cancel()
  }
}

for (const network of [false, true]) {
  test.skipIf(!enabled || process.platform !== 'linux')(
    `live Linux trusted diagnostics (network=${network}) preserve policy and isolate identical commands`,
    async () => {
      const launch = createTrustedLinuxDiagnosticsFixture()
      const { manager } = launch
      const root = realpathSync(mkdtempSync(join(tmpdir(), 'srt-diag-linux-')))
      const dirs = ['a', 'b'].map(name => join(root, name))
      dirs.forEach(dir => mkdirSync(dir))
      const filesystem = { allowWrite: [], denyWrite: [root], denyRead: [] }
      // The report FD must not be inherited. Unix socket creation is allowed
      // only in filesystem-only mode, while both deny writes to the fixture.
      const socketProbe = `/usr/bin/python3 -B -c 'import socket; socket.socket(socket.AF_UNIX)' >/dev/null 2>&1`
      const bridgeProbe = network
        ? `/usr/bin/python3 -B -c 'import socket; socket.create_connection(("127.0.0.1", 3128), 2).close()' || exit 48; `
        : ''
      const command = `test ! -e /proc/self/fd/4 && test ! -e /proc/self/fd/5 || exit 45; ${network ? '!' : ''} ${socketProbe} || exit 46; ${bridgeProbe}( : > target ) 2>/dev/null && exit 47; exit 31`
      const wrap = async (text: string) =>
        launch.wrapFixture(
          await (network
            ? manager.wrapWithSandboxDiagnostics(text, '/bin/sh')
            : manager.wrapWithFilesystemOnlyDiagnostics(
                text,
                '/bin/sh',
                filesystem,
              )),
          network,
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
          ? manager.wrapWithSandboxDiagnostics('exit 31', '/bin/sh')
          : manager.wrapWithFilesystemOnlyDiagnostics(
              'exit 31',
              '/bin/sh',
              filesystem,
            ))
        wrappedCount++
        expect(baseline.linuxReport).toBeUndefined()
        const baselineResult = await run(baseline, dirs[0]!, launch)

        const running: Array<ReturnType<typeof run>> = []
        for (const dir of dirs) {
          const wrapped = await wrap(command)
          wrappedCount++
          expect(wrapped.linuxReport?.fd).toBe(4)
          expect(wrapped.linuxReport?.helperFd).toBe(5)
          running.push(run(wrapped, dir, launch))
        }
        const results = await Promise.all(running)
        expect(baselineResult.code, 'ordinary trusted Linux launch').toBe(31)
        for (const [index, result] of results.entries()) {
          const path = join(dirs[index]!, 'target')
          expect(existsSync(path)).toBe(false)
          expect(result.code, 'private Linux diagnostics fixture').toBe(31)
          expect(result.entries).toContainEqual({
            path,
            access: 'write',
            quality: 'possible-blocked-write',
          })
          expect(result.entries.map(entry => entry.path)).not.toContain(
            join(dirs[1 - index]!, 'target'),
          )
        }
        const disconnected = await wrap(`/bin/sleep 0.5; ${command}`)
        wrappedCount++
        const afterDisconnect = await run(disconnected, dirs[0]!, launch, true)
        expect(afterDisconnect.reportDropped).toBe(true)
        expect(afterDisconnect.code).toBe(31)
        expect(existsSync(join(dirs[0]!, 'target'))).toBe(false)
      } finally {
        launch.cancelReports()
        while (wrappedCount-- > 0) manager.cleanupAfterCommand()
        await manager.reset()
        rmSync(root, { recursive: true, force: true })
      }
    },
    20_000,
  )
}

for (const network of [false, true]) {
  test.skipIf(!enabled || process.platform !== 'darwin')(
    `live macOS diagnostics (network=${network}) attribute Seatbelt denials to identical commands`,
    async () => {
      const manager = createSandboxManager()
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
          expect(result.entries.map(entry => entry.path)).not.toContain(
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
