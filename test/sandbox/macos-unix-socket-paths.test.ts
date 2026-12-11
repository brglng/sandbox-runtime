import { expect, test } from 'bun:test'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'

test('macOS emits distinct exact Unix socket and subtree filters', () => {
  const base = { command: 'true', needsNetworkRestriction: true }
  const defaultProfile = wrapCommandWithSandboxMacOS(base)
  expect(defaultProfile).not.toContain(
    '(allow system-socket (socket-domain AF_UNIX))',
  )
  const endpoint = '/fixture/only.sock'
  const subtree = '/fixture/subtree'
  const profile = wrapCommandWithSandboxMacOS({
    ...base,
    allowUnixSocketPaths: [endpoint],
    allowUnixSockets: [subtree],
  })
  expect(profile).toContain(`remote unix-socket (literal "${endpoint}")`)
  expect(profile).toContain(`local unix-socket (literal "${endpoint}")`)
  expect(profile).not.toContain(`subpath "${endpoint}"`)
  expect(profile).toContain(`remote unix-socket (subpath "${subtree}")`)
})
