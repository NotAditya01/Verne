#!/usr/bin/env bash
set -euo pipefail

issuer=GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5
reflector=CCSSOHTBL3LEWUCBBEB5NJFC2OKFRC74OWEIJIZLRJBGAAU4VMU5NV4W
# The issuer is a public Testnet account used solely as a simulation source.
source_account="$(if [[ -n "${STELLAR_SOURCE:-}" ]]; then printf '%s' "$STELLAR_SOURCE"; else printf '%s' "$issuer"; fi)"
asset="USDC:$issuer"
failed=0

run() {
  printf '$'
  printf ' %q' "$@"
  printf '\n'
  "$@" || failed=1
}

invoke() {
  local id="$1"
  shift
  run stellar contract invoke --id "$id" --network testnet --source "$source_account" --send=no -- "$@"
}

printf '$ stellar contract id asset --network testnet --asset %s\n' "$asset"
if usdc=$(stellar contract id asset --network testnet --asset "$asset"); then
  printf '%s\n' "$usdc"
  invoke "$usdc" symbol
  invoke "$usdc" decimals
else
  failed=1
fi

invoke "$reflector" base
invoke "$reflector" decimals
invoke "$reflector" lastprice --asset '{"Other":"EUR"}'

check_auth_boundary() {
  local url="$1" status
  printf '$ curl -sS --max-time 15 --output /dev/null --write-out %q %s\n' '%{http_code}' "$url"
  if status=$(curl -sS --max-time 15 --output /dev/null --write-out '%{http_code}' "$url"); then
    printf 'HTTP %s\n' "$status"
    if [[ "$status" != 401 && "$status" != 200 ]]; then
      failed=1
    fi
  else
    failed=1
  fi
}

check_auth_boundary https://api.wise-sandbox.com/v2/profiles
check_auth_boundary https://channels.openzeppelin.com/testnet/health

printf '%s\n' 'Wise Sandbox and Reclaim live proof: run npm run golden-vector with .env.local configured.'
printf '%s\n' 'OpenZeppelin Channels submission requires OZ_CHANNELS_API_KEY.'
exit "$failed"
