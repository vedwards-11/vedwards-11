interface Profile {
  id: string
  name: string
  accountId: string
  region: string
  partition: 'Commercial' | 'GovCloud'
  ssoStartUrl: string
}

export function isGovCloudProfile(profile: Profile): boolean {
  return profile.partition === 'GovCloud' || profile.region.startsWith('us-gov-')
}

function isDesignatedProfile(profile: Profile, designated: Profile): boolean {
  return profile.id === designated.id && profile.name === designated.name &&
    profile.accountId === designated.accountId && profile.region === designated.region &&
    profile.partition === 'Commercial' && !isGovCloudProfile(profile)
}

export function supportsAwsLogin(profile: Profile, designated: Profile): boolean {
  return isDesignatedProfile(profile, designated) && !profile.ssoStartUrl
}

export function supportsAmplifyGen3(profile: Profile, designated: Profile): boolean {
  return isDesignatedProfile(profile, designated)
}
