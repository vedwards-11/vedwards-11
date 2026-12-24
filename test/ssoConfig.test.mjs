import assert from 'node:assert/strict'
import test from 'node:test'
import { getSsoConfig } from '../.tmp-test/ssoConfig.js'

const profile = {
  name: 'example',
  accountId: '123456789012',
  region: 'us-east-2',
  ssoRoleName: 'ReadOnly',
  ssoStartUrl: '',
  ssoRegion: 'us-west-2',
}

test('does not generate SSO configuration without a start URL', () => {
  assert.equal(getSsoConfig(profile), null)
  assert.equal(getSsoConfig({ ...profile, ssoStartUrl: '  ' }), null)
})

test('generates the SSO session and profile when a start URL is configured', () => {
  assert.equal(getSsoConfig({ ...profile, ssoStartUrl: 'https://example.awsapps.com/start', ssoRegion: '' }), null)
  assert.equal(getSsoConfig({ ...profile, ssoStartUrl: 'https://example.awsapps.com/start' }),
    `[sso-session example-sso]
sso_start_url = https://example.awsapps.com/start
sso_region = us-west-2
sso_registration_scopes = sso:account:access

[profile example]
sso_session = example-sso
sso_account_id = 123456789012
sso_role_name = ReadOnly
region = us-east-2
output = json`)
})
