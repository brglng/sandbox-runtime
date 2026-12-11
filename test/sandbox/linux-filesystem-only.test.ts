import { expect, test } from 'bun:test'
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  cleanupBwrapMountPoints,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'

test('Linux read mask restores an exact existing public key with a read-only bind', async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'srt-public-key-')))
  const ssh = join(root, '.ssh')
  try {
    mkdirSync(ssh)
    const publicKey = join(ssh, 'id_ed25519.pub')
    writeFileSync(publicKey, 'fixture')
    const wrapped = await wrapCommandWithSandboxLinux({
      command: 'true',
      needsNetworkRestriction: false,
      readConfig: { denyOnly: [ssh], allowWithinDeny: [publicKey] },
      writeConfig: { allowOnly: [root], denyWithinAllow: [ssh] },
      binShell: '/bin/sh',
      allowAllUnixSockets: true,
    })
    expect(wrapped).toContain(
      `--tmpfs ${ssh} --ro-bind ${publicKey} ${publicKey}`,
    )
    expect(wrapped).not.toContain(`--ro-bind ${ssh} ${ssh}`)
    expect(wrapped).not.toContain('--unshare-net')
  } finally {
    cleanupBwrapMountPoints()
    rmSync(root, { recursive: true, force: true })
  }
})

test.skipIf(process.platform !== 'linux')(
  'filesystem-only wrapping retains a read mask without requesting network isolation',
  async () => {
    const manager = createSandboxManager()
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'srt-fs-only-')))
    try {
      const command = await manager.wrapWithFilesystemOnly('true', '/bin/sh', {
        denyRead: [dir],
        denyWrite: [dir],
        allowWrite: [],
      })
      expect(command).toContain(`--tmpfs ${dir}`)
      expect(command).not.toContain('--unshare-net')
      expect(command).not.toContain('apply-seccomp')
    } finally {
      manager.cleanupAfterCommand()
      await manager.reset()
      rmSync(dir, { recursive: true, force: true })
    }
  },
)
