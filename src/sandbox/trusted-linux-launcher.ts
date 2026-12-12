import { accessSync, constants, lstatSync, realpathSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import {
  getBundledApplySeccompPath,
  getBundledSeccompHelperPath,
} from './generate-seccomp-filter.js'
import { snapshotLinuxDiagnosticsHelper } from './linux-filesystem-diagnostics.js'

// The installed runtime must be trusted when loaded. Later managers use the
// same immutable snapshot, even if a workload can write to its original path.
const writeDiagnosticsHelper =
  process.platform === 'linux'
    ? snapshotLinuxDiagnosticsHelper(
        getBundledSeccompHelperPath('apply-seccomp-fs-diagnostics'),
        new URL(
          `./filesystem-diagnostics-helper-${process.arch}.json`,
          import.meta.url,
        ),
        process.arch,
      )
    : undefined

export const trustedLinuxHostPath = '/usr/bin:/bin'

type TrustedSystemExecutable = 'bwrap' | 'socat' | 'true' | 'sh'

export function isTrustedLinuxExecutablePath(
  name: TrustedSystemExecutable,
  canonicalPath: string,
): boolean {
  if (!trustedLinuxHostPath.split(':').includes(dirname(canonicalPath)))
    return false
  const target = basename(canonicalPath)
  // Ubuntu Noble's socat package installs socat -> socat1 in /usr/bin.
  return (
    name === 'sh' ||
    target === name ||
    (name === 'socat' && target === 'socat1')
  )
}

function trustedSystemExecutable(name: TrustedSystemExecutable): string {
  for (const root of trustedLinuxHostPath.split(':')) {
    try {
      const candidate = realpathSync(join(root, name))
      if (!isTrustedLinuxExecutablePath(name, candidate)) continue
      const file = lstatSync(candidate)
      if (!file.isFile() || file.uid !== 0 || file.mode & 0o022) continue
      let directory = dirname(candidate)
      while (true) {
        const info = lstatSync(directory)
        if (!info.isDirectory() || info.uid !== 0 || info.mode & 0o022) break
        if (directory === '/') {
          accessSync(candidate, constants.X_OK)
          return candidate
        }
        directory = dirname(directory)
      }
    } catch {
      /* Try the other system directory. */
    }
  }
  throw new Error(
    `Cannot attest the system ${name} executable in ${trustedLinuxHostPath}`,
  )
}

function executableIdentity(path: string): string {
  const stat = lstatSync(path, { bigint: true })
  return [
    stat.dev,
    stat.ino,
    stat.uid,
    stat.mode,
    stat.size,
    stat.ctimeNs,
  ].join(':')
}

export function resolveTrustedLinuxLauncher(
  workloadEnvironment: NodeJS.ProcessEnv = {},
) {
  if (process.platform !== 'linux')
    throw new Error('Trusted Linux launcher requires Linux')
  const seccomp = getBundledApplySeccompPath()
  if (!seccomp)
    throw new Error(
      'Trusted Linux launcher requires the bundled seccomp helper',
    )
  const bwrapPath = trustedSystemExecutable('bwrap')
  const socatPath = trustedSystemExecutable('socat')
  const truePath = trustedSystemExecutable('true')
  const shell = trustedSystemExecutable('sh')
  const snapshot = [bwrapPath, socatPath, truePath, shell, seccomp].map(
    path => [path, executableIdentity(path)] as const,
  )
  return {
    bwrapPath,
    socatPath,
    truePath,
    shell,
    probeIdentity: snapshot
      .slice(0, 3)
      .map(([, identity]) => identity)
      .join('/'),
    assertUnchanged() {
      if (
        snapshot.some(
          ([path, identity]) => executableIdentity(path) !== identity,
        )
      ) {
        throw new Error(
          'Trusted Linux bootstrap executable changed before launch',
        )
      }
    },
    env: { PATH: trustedLinuxHostPath, LC_ALL: 'C' },
    workloadEnvironment: { ...workloadEnvironment },
    workloadData: undefined as Buffer | undefined,
    seccomp,
    writeDiagnosticsHelper,
  }
}

export type TrustedLinuxLauncher = ReturnType<
  typeof resolveTrustedLinuxLauncher
>
export const supportsTrustedLinuxBootstrap = true
export const supportsPrivateLinuxWorkloadEnvironment = true
