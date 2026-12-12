import { copyFileSync, rmSync } from 'node:fs'

for (const arch of ['x64', 'arm64']) {
  const source = new URL(
    `./${arch}/filesystem-diagnostics-helper.json`,
    import.meta.url,
  )
  const target = new URL(
    `../../dist/sandbox/filesystem-diagnostics-helper-${arch}.json`,
    import.meta.url,
  )
  try {
    copyFileSync(source, target)
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    rmSync(target, { force: true })
  }
}
