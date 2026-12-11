import { expect, test } from 'bun:test'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'

const profileFor = (denyOnly: string[], allowWithinDeny: string[]) =>
  wrapCommandWithSandboxMacOS({
    command: 'true',
    needsNetworkRestriction: false,
    readConfig: { denyOnly, allowWithinDeny },
    writeConfig: undefined,
  })

const subpathDeny = (path: string) => `(deny file-read*\n  (subpath "${path}")`

test('macOS re-emits nested literal and glob read denies after a root read allow', () => {
  const profile = profileFor(
    ['/fixture/restricted', '/fixture/nested/*.txt', '/*.ini'],
    ['/'],
  )
  const allowAt = profile.indexOf('(allow file-read*\n  (subpath "/")')
  expect(allowAt).toBeGreaterThan(-1)
  for (const deny of [
    subpathDeny('/fixture/restricted'),
    '(deny file-read*\n  (regex "^/fixture/nested/',
    '(deny file-read*\n  (regex "^/[^/]*',
  ]) {
    const first = profile.indexOf(deny)
    expect(first).toBeGreaterThan(-1)
    expect(first).toBeLessThan(allowAt)
    expect(profile.lastIndexOf(deny)).toBeGreaterThan(allowAt)
  }
})

test('macOS does not re-emit equal literal or sibling-prefix read denies', () => {
  const profile = profileFor(
    ['/fixture/work', '/fixture/work-other'],
    ['/fixture/work'],
  )
  const allowAt = profile.indexOf(
    '(allow file-read*\n  (subpath "/fixture/work")',
  )
  expect(allowAt).toBeGreaterThan(-1)
  for (const path of ['/fixture/work', '/fixture/work-other']) {
    const deny = subpathDeny(path)
    expect(profile.indexOf(deny)).toBeGreaterThan(-1)
    expect(profile.lastIndexOf(deny)).toBeLessThan(allowAt)
  }
})
