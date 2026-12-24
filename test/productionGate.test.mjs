import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('../deploy_amplify_prod.zsh', import.meta.url))
const hasZsh = spawnSync('zsh', ['--version']).status === 0

test('production gate requires all verification scripts on both branches', { skip: !hasZsh }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'production-gate-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  const repo = join(dir, 'repo')
  const log = join(dir, 'commands.log')
  mkdirSync(bin)
  mkdirSync(repo)
  copyFileSync(script, join(repo, 'deploy_amplify_prod.zsh'))
  writeFileSync(join(bin, 'git'), `#!/bin/sh
echo "git $*" >> "$TEST_LOG"
case "$1" in
  status) exit 0 ;;
  rev-parse) if [ "$2" = "--show-toplevel" ]; then pwd; else echo abc; fi ;;
  checkout) cp "$TEST_FIXTURES/$2.json" package.json ;;
esac
`, { mode: 0o755 })
  writeFileSync(join(bin, 'npm'), '#!/bin/sh\necho "npm $*" >> "$TEST_LOG"\n', { mode: 0o755 })

  for (const branch of ['preview-test', 'main']) {
    for (const missing of ['lint', 'test', 'build']) {
      await t.test(`${branch} missing ${missing}`, () => {
        const scripts = { lint: 'lint', test: 'test', build: 'build' }
        const incomplete = { ...scripts }
        delete incomplete[missing]
        for (const name of ['preview-test', 'main']) {
          writeFileSync(join(dir, `${name}.json`), JSON.stringify({ scripts: name === branch ? incomplete : scripts }))
        }
        writeFileSync(join(repo, 'package.json'), JSON.stringify({ scripts }))
        writeFileSync(log, '')
        const result = spawnSync('zsh', [join(repo, 'deploy_amplify_prod.zsh')], {
          input: 'y\n', encoding: 'utf8',
          env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TEST_LOG: log, TEST_FIXTURES: dir },
        })
        assert.notEqual(result.status, 0)
        assert.match(result.stderr, new RegExp(`Required npm script '${missing}' is missing`))
        const calls = readFileSync(log, 'utf8')
        assert.doesNotMatch(calls, /git push/)
        if (branch === 'preview-test') assert.doesNotMatch(calls, /git merge/)
      })
    }
  }

  await t.test('pushes after both branches pass all checks', () => {
    const scripts = { lint: 'lint', test: 'test', build: 'build' }
    for (const name of ['preview-test', 'main']) {
      writeFileSync(join(dir, `${name}.json`), JSON.stringify({ scripts }))
    }
    writeFileSync(join(repo, 'package.json'), JSON.stringify({ scripts }))
    writeFileSync(log, '')
    const result = spawnSync('zsh', [join(repo, 'deploy_amplify_prod.zsh')], {
      input: 'y\n', encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TEST_LOG: log, TEST_FIXTURES: dir },
    })
    assert.equal(result.status, 0, result.stderr)
    const calls = readFileSync(log, 'utf8')
    for (const step of ['lint', 'test', 'build']) {
      assert.equal(calls.split(`npm run ${step}\n`).length - 1, 2)
    }
    assert.match(calls, /git push origin main/)
  })
})
