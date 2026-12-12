import { createHash } from 'node:crypto'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { run, setup } from '../build-common.js'

const { SRC, OUT, arch } = setup({
  importMetaUrl: import.meta.url,
  requirePlatform: 'linux',
  srcDirName: 'seccomp-src',
})

function toCArray(bytes: Buffer): string {
  const hex = Array.from(bytes, b => '0x' + b.toString(16).padStart(2, '0'))
  const lines: string[] = []
  for (let i = 0; i < hex.length; i += 8) {
    lines.push('    ' + hex.slice(i, i + 8).join(', ') + ',')
  }
  return lines.join('\n')
}

const cflags = ['-static', '-O2', '-Wall', '-Wextra']

const gen = join(OUT, 'seccomp-unix-block')
run([
  'gcc',
  ...cflags,
  '-o',
  gen,
  join(SRC, 'seccomp-unix-block.c'),
  '-lseccomp',
])

const bpf: Record<string, Buffer> = {}
for (const target of ['x86_64', 'aarch64']) {
  const tmp = join(OUT, target + '.bpf')
  run([gen, tmp, target])
  bpf[target] = readFileSync(tmp)
  rmSync(tmp)
}
rmSync(gen)

const header = join(OUT, 'unix-block-bpf.h')
writeFileSync(
  header,
  '#if defined(__x86_64__)\n' +
    'static const unsigned char unix_block_bpf[] = {\n' +
    toCArray(bpf.x86_64) +
    '\n};\n' +
    '#elif defined(__aarch64__)\n' +
    'static const unsigned char unix_block_bpf[] = {\n' +
    toCArray(bpf.aarch64) +
    '\n};\n' +
    '#else\n' +
    '#error "unsupported architecture for unix-block BPF filter"\n' +
    '#endif\n',
)

function buildHelper(
  output: string,
  extra: string[] = [],
  libraries: string[] = [],
) {
  run([
    'gcc',
    ...cflags,
    ...extra,
    '-I',
    OUT,
    '-o',
    output,
    join(SRC, 'apply-seccomp.c'),
    ...libraries,
  ])
  run(['strip', output])
  console.log('built ' + output)
}

buildHelper(join(OUT, 'apply-seccomp'))
const diagnosticsHelper = join(OUT, 'apply-seccomp-fs-diagnostics')
const observerFlags = ['-DSRT_INVOCATION_FS_DIAGNOSTICS']
// Older glibc's static link resolves POSIX timers from librt.
const observerLibraries = ['-lrt']
buildHelper(diagnosticsHelper, observerFlags, observerLibraries)
writeFileSync(
  join(OUT, 'filesystem-diagnostics-helper.json'),
  JSON.stringify({
    abi: 'srt-invocation-fs-diagnostics-v1',
    arch,
    sha256: createHash('sha256')
      .update(readFileSync(diagnosticsHelper))
      .digest('hex'),
  }) + '\n',
)
if (process.argv.includes('--observer-readiness-test')) {
  for (const fault of ['reject', 'deadline', 'committed']) {
    buildHelper(
      join(OUT, `observer-readiness-test-${fault}`),
      [
        ...observerFlags,
        `-DSRT_TEST_${fault.toUpperCase()}`,
        '-Wl,--wrap=ioctl',
        join(SRC, '../../test/sandbox/fixtures/linux-observer-readiness.c'),
      ],
      observerLibraries,
    )
  }
}
rmSync(header)
