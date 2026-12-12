import { expect, test } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  cleanupBwrapMountPoints,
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
  shell: '/usr/bin/dash',
  env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
  workloadEnvironment: { PATH: '/work/fixtures/bin' },
  workloadData: undefined,
  seccomp: '/package/vendor/apply-seccomp',
  probeIdentity: 'fixture',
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
        'http://srt:fixture-proxy-token@localhost:3128',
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
  await expect(
    wrapCommandWithSandboxLinux({
      ...fixture,
      needsNetworkRestriction: true,
      allowAllUnixSockets: true,
      trustedLauncher: { ...launcher },
    }),
  ).rejects.toThrow('requires the Unix-socket filter')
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
  await expect(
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
  ).rejects.toThrow('fixture identity changed')
})

test('trusted Linux profile does not resolve an inner shell using a host command', async () => {
  await expect(
    wrapCommandWithSandboxLinux({
      ...fixture,
      binShell: 'sh',
      needsNetworkRestriction: true,
      trustedLauncher: { ...launcher },
    }),
  ).rejects.toThrow("Shell 'sh' not found in PATH")
})
