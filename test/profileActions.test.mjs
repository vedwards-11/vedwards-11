import assert from 'node:assert/strict'
import test from 'node:test'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { amplifyDeployCommand, isGovCloudProfile, supportsAmplifyGen3, supportsAwsLogin } from '../.tmp-test/profileActions.js'

const designated = {
  id: '1',
  name: 'deployment',
  accountId: '123456789012',
  region: 'us-east-2',
  partition: 'Commercial',
  ssoStartUrl: '',
}

test('only the designated commercial profile offers console login and deployment', () => {
  assert.equal(supportsAwsLogin(designated, designated), true)
  assert.equal(supportsAmplifyGen3(designated, designated), true)
  for (const change of [
    { id: '2' },
    { name: 'other' },
    { accountId: '999999999999' },
    { region: 'us-west-2' },
    { partition: 'GovCloud' },
    { region: 'us-gov-west-1' },
  ]) {
    const profile = { ...designated, ...change }
    assert.equal(supportsAwsLogin(profile, designated), false)
    assert.equal(supportsAmplifyGen3(profile, designated), false)
  }
})

test('SSO profiles do not offer console login', () => {
  const profile = { ...designated, ssoStartUrl: 'https://example.awsapps.com/start' }
  assert.equal(supportsAwsLogin(profile, designated), false)
  assert.equal(supportsAmplifyGen3(profile, designated), true)
  assert.equal(isGovCloudProfile({ ...profile, region: 'us-gov-west-1' }), true)
})

test('preview deployment checks the resolved AWS identity before deploying', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'preview-deploy-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'aws.log')
  writeFileSync(join(dir, 'npm'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  writeFileSync(join(dir, 'aws'), `#!/bin/sh
echo "$1 $AWS_PROFILE $AWS_REGION $AWS_ACCESS_KEY_ID" >> "$TEST_LOG"
if [ "$1" = sts ]; then
  [ "$TEST_STS_FAIL" != 1 ] || exit 1
  printf '%s' "$TEST_IDENTITY"
fi
`, { mode: 0o755 })

  for (const [label, identity, fail, deploys] of [
    ['matching identity', '{"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/role/session"}', false, true],
    ['wrong account', '{"Account":"999999999999","Arn":"arn:aws:iam::999999999999:user/example"}', false, false],
    ['wrong partition', '{"Account":"123456789012","Arn":"arn:aws-us-gov:iam::123456789012:user/example"}', false, false],
    ['malformed identity', 'not json', false, false],
    ['failed identity lookup', '', true, false],
  ]) {
    await t.test(label, () => {
      writeFileSync(log, '')
      const result = spawnSync('/bin/sh', ['-c', amplifyDeployCommand(designated)], {
        encoding: 'utf8',
        env: {
          ...process.env, PATH: `${dir}:${process.env.PATH}`, TEST_LOG: log,
          TEST_IDENTITY: identity, TEST_STS_FAIL: fail ? '1' : '0',
          AWS_ACCESS_KEY_ID: 'test-override',
        },
      })
      assert.equal(result.status, deploys ? 0 : 1, result.stderr)
      const calls = readFileSync(log, 'utf8').trim().split('\n')
      assert.equal(calls[0], 'sts deployment us-east-2 test-override')
      assert.equal(calls.length, deploys ? 2 : 1)
      if (deploys) assert.equal(calls[1], 'amplifygen3 deployment us-east-2 test-override')
      else assert.match(result.stderr, /AWS identity/)
    })
  }
})
