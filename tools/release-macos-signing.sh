#!/bin/bash
# Run only on ephemeral macOS release runners.
set -euo pipefail
: "${MAC_CERTIFICATE:?}" "${MAC_CERTIFICATE_PASSWORD:?}" "${MAC_TEAM_ID:?}"
: "${MAC_APPLE_ID:?}" "${MAC_APP_PASSWORD:?}"

umask 077
certificate="$RUNNER_TEMP/signing.p12"
keychain="$RUNNER_TEMP/knightbus.keychain-db"
trap 'rm -f "$certificate"' EXIT
printf '%s' "$MAC_CERTIFICATE" | base64 -D > "$certificate"
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$certificate" -k "$keychain" -P "$MAC_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain"
security list-keychains -d user -s "$keychain" "$HOME/Library/Keychains/login.keychain-db"
security default-keychain -d user -s "$keychain"
identity=$(security find-identity -v -p codesigning "$keychain" |
  awk -v team="($MAC_TEAM_ID)" '/Developer ID Application:/ && index($0, team) {print $2}')
[[ "$identity" =~ ^[[:xdigit:]]{40}$ ]] || { echo "Expected one Developer ID Application identity for this team"; exit 1; }
profile=knightbus-notary
xcrun notarytool store-credentials "$profile" --apple-id "$MAC_APPLE_ID" --team-id "$MAC_TEAM_ID" --password "$MAC_APP_PASSWORD"
printf 'MAC_IDENTITY=%s\nMAC_NOTARY_PROFILE=%s\nMAC_TEAM_ID=%s\n' "$identity" "$profile" "$MAC_TEAM_ID" >> "$GITHUB_ENV"
