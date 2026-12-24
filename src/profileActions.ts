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

export function amplifyDeployCommand(profile: Profile): string {
  return `npm run build && (
  export AWS_PROFILE=${profile.name} AWS_REGION=${profile.region}
  identity=$(aws sts get-caller-identity --output json) || { echo "Failed to verify AWS identity" >&2; exit 1; }
  if ! printf '%s' "$identity" | node -e 'const fs = require("node:fs"); try { const identity = JSON.parse(fs.readFileSync(0, "utf8")); if (identity.Account !== "${profile.accountId}" || typeof identity.Arn !== "string" || !identity.Arn.startsWith("arn:aws:")) process.exit(1); } catch { process.exit(1); }'; then
    echo "AWS identity does not match the expected commercial account ${profile.accountId}" >&2
    exit 1
  fi
  aws amplifygen3 deploy --prebuilt dist
)`
}
