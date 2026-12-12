// Bubblewrap consumes this descriptor into a read-only file on its private /dev.
// The host never creates a pathname for the payload and stdin is not repurposed.
export const linuxWorkloadDataFd = 3

const maxWorkloadDataBytes = 512 * 1024

export function serializeLinuxWorkloadEnvironment(
  environment: ReadonlyMap<string, string>,
): Buffer {
  let bytes = 0
  const lines: string[] = []
  for (const [name, value] of environment) {
    if (
      !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ||
      name.startsWith('__srt_') ||
      value.includes('\0')
    ) {
      throw new Error(
        'Unsupported entry in the confined Linux workload environment',
      )
    }
    const raw = Buffer.from(value)
    bytes += name.length + 2 + raw.length * 5
    if (bytes > maxWorkloadDataBytes)
      throw new Error(
        'Confined Linux workload environment exceeds the data limit',
      )
    const escaped = Array.from(
      raw,
      byte => `\\0${byte.toString(8).padStart(3, '0')}`,
    ).join('')
    lines.push(`${name}=${escaped}\n`)
  }
  lines.push('__srt_complete=1\n')
  return Buffer.from(lines.join(''))
}

// Only trusted shell builtins run here. The trailing dot preserves newlines in command substitution.
// The redirection is scoped to the loop so that the workload inherits the original stdin.
export const restoreLinuxWorkloadEnvironment = `
exec 3<&-
unset PATH LC_ALL
__srt_complete=
while IFS='=' read -r __srt_name __srt_encoded; do
  if [ "$__srt_name" = __srt_complete ]; then
    __srt_complete=$__srt_encoded
    break
  fi
  __srt_value=$(printf '%b.' "$__srt_encoded") || exit 125
  export "$__srt_name=\${__srt_value%.}" || exit 125
done < "$1" || exit 125
[ "$__srt_complete" = 1 ] || exit 125
shift
exec "$@"`
