import { expect, test } from 'bun:test'
import { rejects } from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import {
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Writable } from 'node:stream'
import {
  checkLinuxDependencies,
  cleanupBwrapMountPoints,
  uid0SandboxError,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import {
  restoreLinuxWorkloadEnvironment,
  serializeLinuxWorkloadEnvironment,
} from '../../src/sandbox/linux-workload-environment.js'
import { quote } from '../../src/utils/shell-quote.js'
import {
  isTrustedLinuxExecutablePath,
  type TrustedLinuxLauncher,
} from '../../src/sandbox/trusted-linux-launcher.js'
import { snapshotLinuxDiagnosticsHelper } from '../../src/sandbox/linux-filesystem-diagnostics.js'

test('trusted Linux accepts the Ubuntu Noble socat package target only under known system bin directories', () => {
  expect(isTrustedLinuxExecutablePath('socat', '/usr/bin/socat1')).toBe(true)
  expect(isTrustedLinuxExecutablePath('socat', '/bin/socat')).toBe(true)
  expect(isTrustedLinuxExecutablePath('socat', '/usr/local/bin/socat1')).toBe(
    false,
  )
  expect(isTrustedLinuxExecutablePath('socat', '/usr/bin/socat2')).toBe(false)
  expect(isTrustedLinuxExecutablePath('bwrap', '/usr/bin/socat1')).toBe(false)
})

const launcher: TrustedLinuxLauncher = {
  bwrapPath: '/usr/bin/bwrap',
  socatPath: '/usr/bin/socat',
  truePath: '/usr/bin/true',
  probeIdentity: 'fixture',
  shell: '/usr/bin/dash',
  env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
  workloadEnvironment: { PATH: '/work/fixtures/bin' },
  workloadData: undefined,
  seccomp: '/package/vendor/apply-seccomp',
  writeDiagnosticsHelper: undefined,
  assertUnchanged() {},
}

// Parse the shell-quoted argument list without executing it or any fixture binaries.
function wrapperArgv(wrapped: string) {
  const parsed = spawnSync(
    '/bin/sh',
    ['-c', `set -- ${wrapped}\nprintf '%s\\0' "$@"`],
    { encoding: 'utf8' },
  )
  expect(parsed.status).toBe(0)
  return parsed.stdout.split('\0').slice(0, -1)
}

const fixture = { command: 'printf fixture', binShell: '/work/workload-shell' }

test('trusted bubblewrap probes use the attested paths and fixed environment, even on a dependency recheck', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'srt-trusted-probe-'))
  const bwrapPath = join(dir, 'bwrap')
  let unchanged = true
  const trustedLauncher: TrustedLinuxLauncher = {
    ...launcher,
    bwrapPath,
    socatPath: '/bin/sh',
    seccomp: '/bin/sh',
    assertUnchanged() {
      if (!unchanged) throw new Error('fixture identity changed')
    },
  }
  try {
    writeFileSync(
      bwrapPath,
      `#!/bin/sh
printf '%s|%s|%s\\n' "$PATH" "$LC_ALL" "$*" >> "$0.calls"
case "$1" in
  --version) echo 'bubblewrap 0.9.0';;
  --help) echo '--disable-userns';;
esac
`,
      { mode: 0o755 },
    )
    const opts = {
      bwrapPath: '/untrusted/bwrap',
      socatPath: '/untrusted/socat',
    }
    expect(
      uid0SandboxError({
        euid: 0,
        hasSetfcap: false,
        bwrap: bwrapPath,
        trusted: trustedLauncher,
      }),
    ).toBeNull()
    for (let i = 0; i < 2; i++) {
      expect(checkLinuxDependencies(opts, trustedLauncher)).toEqual({
        warnings: [],
        errors: [],
      })
    }
    const wrapped = await wrapCommandWithSandboxLinux({
      ...fixture,
      ...opts,
      needsNetworkRestriction: false,
      writeConfig: { allowOnly: [], denyWithinAllow: [] },
      allowAllUnixSockets: true,
      trustedLauncher,
    })
    try {
      const argv = wrapperArgv(wrapped)
      expect(argv[0]).toBe(bwrapPath)
      expect(argv).toContain('--disable-userns')
    } finally {
      cleanupBwrapMountPoints()
    }
    expect(
      readFileSync(`${bwrapPath}.calls`, 'utf8').trim().split('\n'),
    ).toEqual([
      '/usr/bin:/bin|C|--unshare-user --dev-bind / / /usr/bin/true',
      '/usr/bin:/bin|C|--version',
      '/usr/bin:/bin|C|--help',
    ])
    unchanged = false
    expect(() => checkLinuxDependencies(opts, trustedLauncher)).toThrow(
      'fixture identity changed',
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('trusted Linux bootstrap gives both bridges only a fixed shell/env, then filters before restoring workload data', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'srt-bridge fixture-'))
  const httpSocket = join(dir, 'http bridge.sock')
  const socksSocket = join(dir, 'socks bridge.sock')
  // Renderer only checks file existence; never launch bwrap or either helper.
  writeFileSync(httpSocket, '')
  writeFileSync(socksSocket, '')
  const trustedLauncher = {
    ...launcher,
    workloadEnvironment: {
      ...launcher.workloadEnvironment,
      DENIED: 'fixture denied',
      MASKED: 'fixture original',
      HTTP_PROXY: 'fixture overridden',
    },
  }
  try {
    const wrapped = await wrapCommandWithSandboxLinux({
      ...fixture,
      needsNetworkRestriction: true,
      httpSocketPath: httpSocket,
      socksSocketPath: socksSocket,
      proxyAuthToken: 'fixture-proxy-token',
      unsetEnvVars: ['DENIED', 'HTTP_PROXY'],
      setEnvVars: { MASKED: 'fixture masked' },
      trustedLauncher,
    })
    try {
      const argv = wrapperArgv(wrapped)
      expect(argv.slice(0, 10)).toEqual([
        '/usr/bin/bwrap',
        '--new-session',
        '--die-with-parent',
        '--clearenv',
        '--setenv',
        'PATH',
        '/usr/bin:/bin',
        '--setenv',
        'LC_ALL',
        'C',
      ])
      expect(argv.filter(arg => arg === '--setenv')).toHaveLength(2)
      const data = argv[argv.indexOf('--ro-bind-data') + 2]
      expect(
        argv.slice(argv.indexOf('--perms'), argv.indexOf('--perms') + 4),
      ).toEqual(['--perms', '0400', '--ro-bind-data', '3'])
      expect(data).toMatch(/^\/dev\/\.srt-env-/)
      expect(argv.slice(-4, -1)).toEqual(['--', launcher.shell, '-c'])
      const bootstrap = argv.at(-1)!
      expect(bootstrap.split('\n')).toContain(
        `${quote([launcher.socatPath, 'TCP-LISTEN:3128,fork,reuseaddr,nodelay', `UNIX-CONNECT:${httpSocket}`])} </dev/null >/dev/null 2>&1 &`,
      )
      expect(bootstrap.split('\n')).toContain(
        `${quote([launcher.socatPath, 'TCP-LISTEN:1080,fork,reuseaddr,nodelay', `UNIX-CONNECT:${socksSocket}`])} </dev/null >/dev/null 2>&1 &`,
      )
      expect(bootstrap).toContain('http_pid=$!')
      expect(bootstrap).toContain('socks_pid=$!')
      expect(bootstrap).toContain('kill "$pid"')
      expect(bootstrap).toContain('wait; exit "$rc"')
      expect(bootstrap).toEndWith(
        quote([
          launcher.seccomp,
          launcher.shell,
          '-c',
          restoreLinuxWorkloadEnvironment,
          'srt-env',
          data!,
          fixture.binShell,
          '-c',
          fixture.command,
        ]),
      )
      expect(bootstrap.indexOf('TCP-LISTEN:1080')).toBeLessThan(
        bootstrap.indexOf(launcher.seccomp),
      )
      expect(wrapped).not.toContain('fixture-proxy-token')
      expect(wrapped).not.toContain('/work/fixtures/bin')
      const payload = trustedLauncher.workloadData!.toString()
      const payloadEnv = new Map(
        payload
          .split('\n')
          .filter(Boolean)
          .map(line => {
            const eq = line.indexOf('=')
            return [
              line.slice(0, eq),
              Buffer.from(
                Array.from(
                  line.slice(eq + 1).matchAll(/\\0([0-7]{3})/g),
                  ([, octal]) => parseInt(octal!, 8),
                ),
              ).toString(),
            ]
          }),
      )
      expect(payloadEnv.has('DENIED')).toBe(false)
      expect(payloadEnv.get('MASKED')).toBe('fixture masked')
      expect(payloadEnv.get('PATH')).toBe('/work/fixtures/bin')
      expect(payloadEnv.get('HTTP_PROXY')).toBe(
        'http://srt.cHJpbnRmIGZpeHR1cmU%3D:fixture-proxy-token@localhost:3128',
      )
    } finally {
      cleanupBwrapMountPoints()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('trusted Linux launches without a bridge preserve filtered network and filesystem-only modes', async () => {
  for (const needsNetworkRestriction of [true, false]) {
    const wrapped = await wrapCommandWithSandboxLinux({
      ...fixture,
      needsNetworkRestriction,
      allowAllUnixSockets: !needsNetworkRestriction,
      writeConfig: needsNetworkRestriction
        ? undefined
        : { allowOnly: [], denyWithinAllow: [] },
      trustedLauncher: { ...launcher },
    })
    try {
      expect(wrapped.includes('--unshare-net')).toBe(needsNetworkRestriction)
      expect(wrapped.includes(launcher.seccomp)).toBe(needsNetworkRestriction)
      expect(wrapped).toContain('--ro-bind-data 3')
      expect(wrapped).not.toContain(launcher.socatPath)
    } finally {
      cleanupBwrapMountPoints()
    }
  }
  await rejects(
    wrapCommandWithSandboxLinux({
      ...fixture,
      needsNetworkRestriction: true,
      allowAllUnixSockets: true,
      trustedLauncher: { ...launcher },
    }),
    /requires the Unix-socket filter/,
  )
})

test('trusted no-bridge observation metadata is assigned to the filter, not the bootstrap environment', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'srt-observe fixture-'))
  const observeSocketPath = join(dir, 'observe socket')
  writeFileSync(observeSocketPath, '')
  try {
    const trustedLauncher = { ...launcher }
    const wrapped = await wrapCommandWithSandboxLinux({
      ...fixture,
      needsNetworkRestriction: true,
      observeSocketPath,
      trustedLauncher,
    })
    try {
      const argv = wrapperArgv(wrapped)
      expect(argv.filter(arg => arg === '--setenv')).toHaveLength(2)
      const bootstrap = argv.at(-1)!
      expect(bootstrap).toStartWith(
        `SRT_OBSERVE_SOCK=${quote([observeSocketPath])} SRT_ENCODED_CMD=`,
      )
      expect(bootstrap).toContain(
        ` exec ${launcher.seccomp} ${launcher.shell} -c `,
      )
      expect(trustedLauncher.workloadData!.toString()).not.toContain(
        'SRT_OBSERVE_SOCK=',
      )
    } finally {
      cleanupBwrapMountPoints()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('trusted workload restore preserves exact text and stdin, and refuses incomplete data', () => {
  const dir = mkdtempSync(join(tmpdir(), 'srt-payload-fixture-'))
  const payloadPath = join(dir, 'payload')
  const value = "literal 'fixture' = café\\text\n\n"
  const data = serializeLinuxWorkloadEnvironment(new Map([['FIXTURE', value]]))
  const run = () =>
    spawnSync(
      '/bin/sh',
      [
        '-c',
        restoreLinuxWorkloadEnvironment,
        'srt-env',
        payloadPath,
        '/bin/sh',
        '-c',
        'read -r line; printf "%s|%s" "$FIXTURE" "$line"',
      ],
      {
        input: 'stdin fixture\n',
        encoding: 'utf8',
        env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
      },
    )
  try {
    writeFileSync(payloadPath, data)
    expect(run()).toMatchObject({ status: 0, stdout: `${value}|stdin fixture` })
    writeFileSync(payloadPath, data.subarray(0, -4))
    expect(run()).toMatchObject({ status: 125, stdout: '' })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('trusted Linux profile refuses a changed bootstrap snapshot before rendering', async () => {
  await rejects(
    wrapCommandWithSandboxLinux({
      ...fixture,
      needsNetworkRestriction: true,
      trustedLauncher: {
        ...launcher,
        assertUnchanged() {
          throw new Error('fixture identity changed')
        },
      },
    }),
    /fixture identity changed/,
  )
})

test('trusted Linux profile does not resolve an inner shell using a host command', async () => {
  await rejects(
    wrapCommandWithSandboxLinux({
      ...fixture,
      binShell: 'sh',
      needsNetworkRestriction: true,
      trustedLauncher: { ...launcher },
    }),
    /Shell 'sh' not found in PATH/,
  )
})

test('trusted diagnostics launch only the private snapshot; the bridge setup and filter policy are preserved', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'srt-private-report-'))
  const proxy = join(dir, 'proxy.sock')
  writeFileSync(proxy, '')
  const tag = 'a'.repeat(32)
  let wrapped = 0
  try {
    for (const network of [true, false]) {
      const common = {
        ...fixture,
        needsNetworkRestriction: network,
        allowAllUnixSockets: !network,
        httpSocketPath: network ? proxy : undefined,
        socksSocketPath: network ? proxy : undefined,
        writeConfig: { allowOnly: [], denyWithinAllow: [] },
      }
      const wrappedCommand = await wrapCommandWithSandboxLinux({
        ...common,
        trustedLauncher: { ...launcher },
      })
      wrapped++
      const usual = wrapperArgv(wrappedCommand)
      expect(usual.filter(arg => arg === '--ro-bind-data')).toHaveLength(1)
      const diagnosed = await wrapCommandWithSandboxLinux({
        ...common,
        trustedLauncher: { ...launcher },
        openFilesystemDiagnostics: () => tag,
      })
      wrapped++
      const argv = wrapperArgv(diagnosed)
      const helperMount = argv.findIndex(arg =>
        arg.startsWith('/dev/.srt-fs-diagnostics-'),
      )
      const snapshot = argv[helperMount]
      expect(argv.slice(helperMount - 4, helperMount + 6)).toEqual([
        '--perms',
        '0500',
        '--ro-bind-data',
        '5',
        snapshot,
        '--',
        snapshot,
        network ? 'restrict-unix' : 'observe-only',
        tag,
        network ? '--bridge' : '--',
      ])
      const normalized = (args: string[], end: number) =>
        args
          .slice(0, end)
          .map(arg => arg.replace(/^\/dev\/\.srt-env-.*$/, '(payload)'))
      expect(normalized(argv, helperMount - 4)).toEqual(
        normalized(usual, usual.indexOf('--')),
      )
      if (network) {
        expect(argv[helperMount + 6]).toBe(launcher.shell)
        const script = argv[helperMount + 7]!
        expect(script.slice(0, script.indexOf('printf R; wait'))).toBe(
          usual.at(-1)!.slice(0, usual.at(-1)!.indexOf(`${launcher.seccomp} `)),
        )
      }
      expect(argv.includes('--unshare-net')).toBe(network)
    }
  } finally {
    while (wrapped-- > 0) cleanupBwrapMountPoints()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('snapshotLinuxDiagnosticsHelper transfers the same bytes after the source is replaced, without exposing a mutable buffer', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'srt-report-snapshot-')))
  const helper = join(dir, 'helper')
  const alias = join(dir, 'alias')
  const manifest = pathToFileURL(join(dir, 'trusted.json'))
  const original = Buffer.alloc(64)
  original.writeUInt32BE(0x7f454c46)
  original[4] = 2
  original[5] = 1
  original[6] = 1
  original.writeUInt16LE(2, 16)
  original.writeUInt16LE(62, 18)
  const sha256 = createHash('sha256').update(original).digest('hex')
  const build = { arch: 'x64', abi: 'srt-invocation-fs-diagnostics-v1', sha256 }
  function snapshot(path: string) {
    return snapshotLinuxDiagnosticsHelper(path, manifest, 'x64')
  }
  try {
    writeFileSync(helper, original)
    symlinkSync(helper, alias)
    expect(snapshot(helper)).toBeUndefined()
    for (const mismatch of [
      { arch: 'arm64' },
      { abi: 'other' },
      { sha256: '0'.repeat(64) },
    ]) {
      writeFileSync(manifest, JSON.stringify({ ...build, ...mismatch }))
      expect(snapshot(helper)).toBeUndefined()
    }
    const wrongMachine = Buffer.from(original)
    wrongMachine.writeUInt16LE(183, 18)
    writeFileSync(helper, wrongMachine)
    writeFileSync(
      manifest,
      JSON.stringify({
        ...build,
        sha256: createHash('sha256').update(wrongMachine).digest('hex'),
      }),
    )
    expect(snapshot(helper)).toBeUndefined()
    writeFileSync(helper, original)
    writeFileSync(manifest, JSON.stringify(build))
    const write = snapshot(helper)
    expect(write).toBeDefined()
    expect(snapshot(alias)).toBeUndefined()
    renameSync(helper, join(dir, 'old'))
    writeFileSync(helper, 'replacement')
    for (let i = 0; i < 2; i++) {
      const bytes = await new Promise<Buffer>(resolve => {
        write?.(
          new Writable({
            write(chunk: Buffer, _encoding, done) {
              resolve(Buffer.from(chunk))
              chunk.fill(0)
              done()
            },
          }),
        )
      })
      expect(bytes).toEqual(original)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Linux diagnostics are unavailable without a private proc mount', async () => {
  const command = await wrapCommandWithSandboxLinux({
    ...fixture,
    writeConfig: { allowOnly: [], denyWithinAllow: [] },
    trustedLauncher: { ...launcher },
    needsNetworkRestriction: false,
    allowAllUnixSockets: true,
    enableWeakerNestedSandbox: true,
    openFilesystemDiagnostics: () => {
      throw new Error('must not open a report')
    },
  })
  try {
    const argv = wrapperArgv(command)
    expect(argv).not.toContain('--proc')
    expect(argv.filter(arg => arg === '--ro-bind-data')).toHaveLength(1)
  } finally {
    cleanupBwrapMountPoints()
  }
})
