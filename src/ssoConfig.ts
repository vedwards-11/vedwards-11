interface SsoProfile {
  name: string
  accountId: string
  region: string
  ssoStartUrl: string
  ssoRegion: string
  ssoRoleName: string
}

export function getSsoConfig(profile: SsoProfile): string | null {
  const startUrl = profile.ssoStartUrl.trim()
  const ssoRegion = profile.ssoRegion.trim()
  if (!startUrl || !ssoRegion) return null

  return `[sso-session ${profile.name}-sso]\nsso_start_url = ${startUrl}\nsso_region = ${ssoRegion}\nsso_registration_scopes = sso:account:access\n\n[profile ${profile.name}]\nsso_session = ${profile.name}-sso\nsso_account_id = ${profile.accountId}\nsso_role_name = ${profile.ssoRoleName}\nregion = ${profile.region}\noutput = json`
}
