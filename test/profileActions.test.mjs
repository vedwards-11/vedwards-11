import assert from 'node:assert/strict'
import test from 'node:test'
import { isGovCloudProfile, supportsAmplifyGen3, supportsAwsLogin } from '../.tmp-test/profileActions.js'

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
