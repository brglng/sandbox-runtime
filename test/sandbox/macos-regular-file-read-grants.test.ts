import { expect, spyOn, test } from 'bun:test'
import { rejects } from 'node:assert/strict'
import * as childProcess from 'node:child_process'
import {
  linkSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createSandboxManager } from '../../src/index.js'
import {
  generateExactFileRules,
  wrapCommandWithSandboxMacOS,
} from '../../src/sandbox/macos-sandbox-utils.js'

const root = '/private/tmp/example-workspace'
const grant = `${root}/approved.txt`
const hardDeny = `${root}/private`
const legacyException = `${hardDeny}/legacy.txt`
const config = {
  denyRead: [hardDeny],
  denyWrite: [],
  allowRead: [root],
  allowWrite: [root],
  allowReadFiles: [legacyException],
  regularFileReadGrants: [grant],
}
const render = (fs = config) => generateExactFileRules(fs, 'test', false)

test('macOS regular-file read grants deny the subtree before allowing only literal file reads', () => {
  const rules = render()
  const softDeny = `(deny file-read* (subpath "${grant}"))`
  const literalRead = `(allow file-read-data file-read-metadata (require-all (literal "${grant}") (vnode-type REGULAR-FILE)))`
  const hardReadDeny = `(deny file-read* (subpath "${hardDeny}"))`
  expect(rules).toContain(softDeny)
  expect(rules.indexOf(literalRead)).toBeGreaterThan(rules.indexOf(softDeny))
  expect(rules.indexOf(hardReadDeny)).toBeGreaterThan(
    rules.indexOf(literalRead),
  )
  expect(rules).toContain(`(allow file-read* (literal "${legacyException}"))`)
  expect(rules.join('\n')).toContain(`(require-not (subpath "${grant}"))`)
  expect(rules).toContain(`(deny file-write* (subpath "${grant}"))`)
  expect(rules).toContain(`(deny file-link (subpath "${grant}"))`)
  for (const op of ['file-write-unlink', 'file-write-create']) {
    expect(rules.join('\n')).toContain(`(deny ${op}\n  (literal "${root}")`)
  }
  expect(rules.join('\n')).not.toContain(
    `(allow file-read* (subpath "${grant}"))`,
  )
})

test('macOS regular-file read grants reject ancestor, same-path and descendant overlap', () => {
  for (const field of ['denyRead', 'denyWrite', 'allowReadFiles'] as const) {
    for (const overlap of [
      root,
      grant,
      grant.toUpperCase(),
      `${grant}/child`,
    ]) {
      expect(() => render({ ...config, [field]: [overlap] })).toThrow(
        'not representable',
      )
    }
  }
  expect(() =>
    render({ ...config, regularFileReadGrants: [grant, `${grant}/child`] }),
  ).toThrow('not representable')
  expect(() =>
    render({ ...config, regularFileReadGrants: [`${root}/./file`] }),
  ).toThrow('normalized absolute literal paths')
  const without = render({ ...config, regularFileReadGrants: [] })
  expect(without).toContain('(allow file-read-metadata (vnode-type DIRECTORY))')
  expect(without.join('\n')).not.toContain('REGULAR-FILE')
})

test('macOS regular-file read grants reject noncanonical, nonregular and multiply linked files', () => {
  const temp = mkdtempSync(join(tmpdir(), 'srt-grant-validation-'))
  try {
    const workspace = realpathSync.native(temp)
    const approved = join(workspace, 'approved')
    const symlink = join(workspace, 'symlink')
    const hardLink = join(workspace, 'hard-link')
    const protectedAlias = join(workspace, 'parent-alias')
    writeFileSync(approved, 'fixture')
    symlinkSync(approved, symlink)
    symlinkSync(workspace, protectedAlias, 'dir')
    const wrap = (grant: string, denyRead: string[] = []) =>
      wrapCommandWithSandboxMacOS({
        command: ':',
        binShell: '/bin/sh',
        needsNetworkRestriction: false,
        readConfig: undefined,
        writeConfig: undefined,
        exactFilesystem: {
          denyRead,
          denyWrite: [],
          allowRead: [],
          allowWrite: [],
          allowReadFiles: [],
          regularFileReadGrants: [grant],
        },
      })
    expect(() => wrap(approved, [join(protectedAlias, 'approved')])).toThrow(
      'not representable',
    )
    linkSync(approved, hardLink)
    for (const invalid of [
      workspace,
      join(workspace, 'missing'),
      symlink,
      approved,
      hardLink,
    ]) {
      expect(() => wrap(invalid)).toThrow(
        'require existing canonical regular files',
      )
    }
  } finally {
    rmSync(temp, { recursive: true, force: true })
  }
})

test('unsupported string and argv wrappers reject per-call regular-file grants before spawning', async () => {
  const { allowReadFiles, regularFileReadGrants, ...rest } = config
  const filesystem = {
    ...rest,
    macOSExactFilesystem: { allowReadFiles, regularFileReadGrants },
  }
  const manager = createSandboxManager()
  const originalPlatform = Object.getOwnPropertyDescriptor(process, 'platform')!
  const wraps: Promise<unknown>[] = []
  try {
    for (const platform of ['win32', 'linux', 'freebsd']) {
      Object.defineProperty(process, 'platform', { value: platform })
      wraps.push(
        manager.wrapWithSandbox(':', '/bin/sh', { filesystem }),
        manager.wrapWithFilesystemOnly(':', '/bin/sh', filesystem),
        manager.wrapWithSandboxDiagnostics(':', '/bin/sh', { filesystem }),
        manager.wrapWithFilesystemOnlyDiagnostics(':', '/bin/sh', filesystem),
        manager.wrapWithSandboxArgv(':', '/bin/sh', { filesystem }),
      )
    }
  } finally {
    Object.defineProperty(process, 'platform', originalPlatform)
  }
  await Promise.all(
    wraps.map(wrap => rejects(wrap, /requires macOS filesystem enforcement/)),
  )
})

test.if(process.platform === 'darwin')(
  'macOS regular-file read grants wrap without running sandbox-exec',
  async () => {
    const temp = mkdtempSync(join(tmpdir(), 'srt-wrap-grant-'))
    const spawn = spyOn(childProcess, 'spawn')
    const spawnSync = spyOn(childProcess, 'spawnSync')
    try {
      const approved = join(realpathSync.native(temp), 'approved')
      writeFileSync(approved, 'fixture')
      const wrapped = await createSandboxManager().wrapWithSandbox(
        'printf harmless',
        '/bin/sh',
        {
          filesystem: {
            denyRead: [],
            denyWrite: [],
            allowWrite: [],
            macOSExactFilesystem: {
              allowReadFiles: [],
              regularFileReadGrants: [approved],
            },
          },
        },
      )
      expect(wrapped).toContain('/usr/bin/sandbox-exec')
      expect(wrapped).toContain('vnode-type REGULAR-FILE')
      expect(spawn).not.toHaveBeenCalled()
      expect(spawnSync).not.toHaveBeenCalled()
    } finally {
      spawn.mockRestore()
      spawnSync.mockRestore()
      rmSync(temp, { recursive: true, force: true })
    }
  },
)

test.if(
  process.platform === 'darwin' &&
    process.env.SRT_REQUIRE_MACOS_REGULAR_FILE_READ_GRANTS === '1',
)(
  'macOS regular-file read grants allow the approved file only and keep hard denies in effect',
  async () => {
    const temp = mkdtempSync('/private/tmp/srt-live-grant-')
    try {
      const workspace = realpathSync.native(temp)
      const approved = join(workspace, 'approved')
      const denied = join(workspace, 'denied')
      const neighbor = join(workspace, 'neighbor')
      for (const entry of [approved, denied, neighbor])
        writeFileSync(entry, 'fixture')
      const filesystem = {
        denyRead: [denied],
        denyWrite: [],
        allowWrite: [workspace],
        macOSExactFilesystem: {
          allowReadFiles: [],
          regularFileReadGrants: [approved],
        },
      }
      const manager = createSandboxManager()
      for (const invalid of [workspace, join(workspace, 'missing')]) {
        await rejects(
          manager.wrapWithFilesystemOnly(':', '/bin/sh', {
            ...filesystem,
            macOSExactFilesystem: {
              allowReadFiles: [],
              regularFileReadGrants: [invalid],
            },
          }),
          /require existing canonical regular files|not representable/,
        )
      }
      const command = `
      [ "$(/bin/cat approved)" = fixture ] || exit 1
      [ "$(/bin/cat neighbor)" = fixture ] || exit 2
      if /bin/cat denied; then exit 3; fi
      if (printf denied >> approved); then exit 4; fi
      printf ok
    `
      const wrapped = await manager.wrapWithFilesystemOnly(
        command,
        '/bin/sh',
        filesystem,
      )
      const result = childProcess.spawnSync('/bin/sh', ['-c', wrapped], {
        cwd: workspace,
        env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
        encoding: 'utf8',
        timeout: 3000,
      })
      expect(result.status).toBe(0)
      expect(result.stdout).toBe('ok')
    } finally {
      rmSync(temp, { recursive: true, force: true })
    }
  },
)
