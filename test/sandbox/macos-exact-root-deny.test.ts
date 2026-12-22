import { describe, expect, it } from 'bun:test'
import { generateExactFileRules } from '../../src/sandbox/macos-sandbox-utils.js'

describe('generateExactFileRules deny-by-default root reads', () => {
  it('emits deny-by-default root read/write rules with literal root and allowed subtrees', () => {
    const rules = generateExactFileRules(
      {
        denyRead: ['/'],
        denyWrite: ['/'],
        allowRead: ['/workspace'],
        allowWrite: ['/workspace'],
        allowReadFiles: [],
      },
      'TAG',
      true,
    )
    expect(rules).not.toContain('(allow file-read*)')
    expect(rules[0]).toBe(
      '(deny file-read* (subpath "/") (with message "TAG"))',
    )
    expect(rules[1]).toBe('(allow file-read* (literal "/"))')
    expect(rules[2]).toBe(
      '(allow file-read-metadata (literal "/etc") (literal "/var"))',
    )
    expect(rules).toContain('(allow file-read* (subpath "/System"))')
    expect(rules).toContain('(allow file-read* (subpath "/usr/lib"))')
    expect(rules).toContain('(allow file-read* (subpath "/bin"))')
    expect(rules).toContain('(allow file-read* (subpath "/dev"))')
    expect(rules).toContain('(allow file-read* (subpath "/opt/homebrew"))')
    expect(rules).toContain('(allow file-read* (subpath "/private/etc/ssl"))')
    expect(rules).toContain('(allow file-read* (subpath "/workspace"))')
    expect(rules).toContain('(allow file-read-metadata (vnode-type DIRECTORY))')
    const denyRootWriteIdx = rules.indexOf(
      '(deny file-write* (subpath "/") (with message "TAG"))',
    )
    const allowWorkspaceWriteIdx = rules.indexOf(
      '(allow file-write* (subpath "/workspace"))',
    )
    expect(denyRootWriteIdx).toBeGreaterThanOrEqual(0)
    expect(allowWorkspaceWriteIdx).toBeGreaterThan(denyRootWriteIdx)
    expect(rules.slice(allowWorkspaceWriteIdx + 1)).not.toContain(
      '(deny file-write* (subpath "/") (with message "TAG"))',
    )
  })

  it('enforces narrower denies inside allowed subtrees and single-file exceptions', () => {
    const rules = generateExactFileRules(
      {
        denyRead: ['/', '/workspace/.env', '/Users/me/.ssh'],
        denyWrite: ['/', '/workspace/.env', '/Users/me/.ssh'],
        allowRead: ['/workspace'],
        allowWrite: ['/workspace'],
        allowReadFiles: ['/Users/me/.ssh/known_hosts'],
      },
      'TAG',
      false,
    )
    expect(
      rules.indexOf('(allow file-read* (subpath "/workspace"))'),
    ).toBeLessThan(
      rules.indexOf('(deny file-read* (subpath "/workspace/.env"))'),
    )
    expect(
      rules.indexOf('(deny file-read* (subpath "/Users/me/.ssh"))'),
    ).toBeLessThan(
      rules.indexOf(
        '(allow file-read* (literal "/Users/me/.ssh/known_hosts"))',
      ),
    )
    expect(
      rules.indexOf('(allow file-write* (subpath "/workspace"))'),
    ).toBeLessThan(
      rules.indexOf('(deny file-write* (subpath "/workspace/.env"))'),
    )
  })

  it('excludes essential system paths explicitly denied in denyRead', () => {
    const rules = generateExactFileRules(
      {
        denyRead: ['/', '/opt/homebrew'],
        denyWrite: ['/', '/opt/homebrew'],
        allowRead: ['/workspace'],
        allowWrite: [],
        allowReadFiles: [],
      },
      'TAG',
      false,
    )
    expect(rules).not.toContain('(allow file-read* (subpath "/opt/homebrew"))')
    expect(rules).toContain('(deny file-read* (subpath "/opt/homebrew"))')
    expect(rules).toContain('(allow file-read* (subpath "/System"))')
  })

  it('supports regular-file read grants under deny-by-default root', () => {
    const rules = generateExactFileRules(
      {
        denyRead: ['/'],
        denyWrite: ['/'],
        allowRead: ['/workspace'],
        allowWrite: [],
        allowReadFiles: [],
        regularFileReadGrants: ['/other/file.txt'],
      },
      'TAG',
      false,
    )
    expect(rules).toContain(
      '(allow file-read-data file-read-metadata (require-all (literal "/other/file.txt") (vnode-type REGULAR-FILE)))',
    )
    expect(rules).toContain('(deny file-link (subpath "/other/file.txt"))')
    expect(rules).toContain(
      '(allow file-read-metadata (require-all (vnode-type DIRECTORY) (require-not (subpath "/other/file.txt"))))',
    )
  })

  it('still rejects genuinely overlapping rules', () => {
    expect(() =>
      generateExactFileRules(
        {
          denyRead: ['/'],
          denyWrite: ['/'],
          allowRead: ['/'],
          allowWrite: [],
          allowReadFiles: [],
        },
        'TAG',
        false,
      ),
    ).toThrow('Overlapping exact macOS filesystem rules are not representable')

    expect(() =>
      generateExactFileRules(
        {
          denyRead: [],
          denyWrite: ['/'],
          allowRead: [],
          allowWrite: ['/workspace'],
          allowReadFiles: [],
        },
        'TAG',
        false,
      ),
    ).toThrow('Overlapping exact macOS filesystem rules are not representable')

    expect(() =>
      generateExactFileRules(
        {
          denyRead: ['/', '/workspace/.env'],
          denyWrite: ['/', '/workspace/.env'],
          allowRead: ['/workspace/.env/sub'],
          allowWrite: [],
          allowReadFiles: [],
        },
        'TAG',
        false,
      ),
    ).toThrow('Overlapping exact macOS filesystem rules are not representable')

    expect(() =>
      generateExactFileRules(
        {
          denyRead: ['/'],
          denyWrite: ['/'],
          allowRead: ['/workspace'],
          allowWrite: [],
          allowReadFiles: [],
          regularFileReadGrants: ['/'],
        },
        'TAG',
        false,
      ),
    ).toThrow('Overlapping exact macOS filesystem rules are not representable')
  })
})
