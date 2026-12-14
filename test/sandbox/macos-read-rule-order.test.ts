import { expect, test } from 'bun:test'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'

const profileFor = (denyOnly: string[], allowWithinDeny: string[]) =>
  wrapCommandWithSandboxMacOS({
    command: 'true',
    needsNetworkRestriction: false,
    readConfig: { denyOnly, allowWithinDeny },
    writeConfig: undefined,
  })

const subpath = (path: string) => `(subpath "${path}")`
const denyRules = (profile: string): RegExpMatchArray[] => [
  ...profile.matchAll(/^\(deny file-read\*\n[\s\S]*?(?=^\()/gm),
]

test('macOS re-emits nested literal and glob read denies after a root read allow', () => {
  const profile = profileFor(
    ['/fixture/restricted', '/fixture/nested/*.txt', '/*.ini'],
    ['/'],
  )
  const allowAt = profile.indexOf('(allow file-read*\n  (subpath "/")')
  expect(allowAt).toBeGreaterThan(-1)
  const [before, after] = denyRules(profile)
  expect(before!.index).toBeLessThan(allowAt)
  expect(after!.index).toBeGreaterThan(allowAt)
  for (const filter of [
    subpath('/fixture/restricted'),
    '(regex "^/fixture/nested/',
    '(regex "^/[^/]*',
  ]) {
    expect(before![0]).toContain(filter)
    expect(after![0]).toContain(filter)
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
    const rules = denyRules(profile).filter(([rule]) =>
      rule.includes(subpath(path)),
    )
    expect(rules).toHaveLength(1)
    expect(rules[0]!.index).toBeLessThan(allowAt)
  }
})
