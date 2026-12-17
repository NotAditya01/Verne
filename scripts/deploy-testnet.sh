#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit
cd "$(dirname "$0")/.."

issuer=GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5
oracle=CCSSOHTBL3LEWUCBBEB5NJFC2OKFRC74OWEIJIZLRJBGAAU4VMU5NV4W
witness=244897572368eadf65bfbc5aec98d8e5443a9072
identity=veren-deployer
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Use a private, short-lived CLI config for an optional Testnet signing key.
if [[ -n "${STELLAR_DEPLOYER_KEY:-}" ]]; then
    [[ $STELLAR_DEPLOYER_KEY =~ ^S[A-Z2-7]{55}$ ]] || exit 1
    export XDG_CONFIG_HOME="$work/config"
    mkdir -p "$XDG_CONFIG_HOME/stellar/identity"
    printf 'secret_key = "%s"\n' "$STELLAR_DEPLOYER_KEY" >"$XDG_CONFIG_HOME/stellar/identity/$identity.toml"
    unset STELLAR_DEPLOYER_KEY
    admin=$(stellar keys address "$identity" 2>/dev/null)
elif ! admin=$(stellar keys address "$identity" 2>/dev/null); then
    stellar keys generate "$identity" --network testnet --fund >/dev/null
    admin=$(stellar keys address "$identity")
fi
[[ $admin =~ ^G[A-Z2-7]{55}$ ]]
status=$(curl -sS --retry 2 --max-time 20 -o /dev/null -w '%{http_code}' "https://horizon-testnet.stellar.org/accounts/$admin")
case $status in
    200) ;;
    404) stellar keys fund "$identity" --network testnet ;;
    *) echo "Testnet account lookup failed (HTTP $status)" >&2; exit 1 ;;
esac

cargo build --locked --target wasm32v1-none --release \
    -p reclaim-verifier -p compliance-policy -p zktls-escrow
usdc=$(stellar contract id asset --network testnet --asset "USDC:$issuer")

# CLI 25 wraps the instance JSON in a CSV record. Decode its Soroban values.
read_instance() {
    local id=$1
    if ! stellar contract read --network testnet --id "$id" --output json >"$work/raw" 2>"$work/error"; then
        if grep -q 'no matching contract data entries' "$work/error"; then
            return 2
        fi
        cat "$work/error" >&2
        return 1
    fi
    python3 - "$work/raw" >"$work/$id" <<'PY'
import csv, json, sys

def decode(value):
    (kind, inner), = value.items()
    if kind == 'vec':
        return [decode(item) for item in inner]
    if kind == 'map':
        return {decode(pair['key']): decode(pair['val']) for pair in inner}
    if kind in ('i128', 'u64', 'u32'):
        return int(inner)
    return inner

with open(sys.argv[1], newline='') as stream:
    row = next(csv.reader(stream))
instance = json.loads(row[1])['contract_instance']
state = {'wasm': instance['executable']['wasm']}
for entry in instance['storage']:
    key = '.'.join(decode(entry['key']))
    state[key] = decode(entry['val'])
json.dump(state, sys.stdout)
PY
}

deploy() {
    local name=$1 salt id wasm actual code
    wasm="target/wasm32v1-none/release/$(tr '-' '_' <<<"$name").wasm"
    salt=$(printf 'veren-bridge-v1:%s' "$name" | sha256sum | cut -d' ' -f1)
    id=$(stellar contract id wasm --network testnet --source "$admin" --salt "$salt")
    if read_instance "$id"; then
        echo "Found $name on Testnet" >&2
    else
        code=$?
        if [[ $code != 2 ]]; then return "$code"; fi
        actual=$(stellar contract deploy --network testnet --source "$identity" \
            --wasm "$wasm" --salt "$salt" -- --admin "$admin")
        [[ $actual == "$id" ]]
        read_instance "$id"
    fi
    python3 - "$work/$id" "$admin" "$wasm" <<'PY'
import hashlib, json, pathlib, sys
state = json.loads(pathlib.Path(sys.argv[1]).read_text())
if state.get('Admin') != sys.argv[2]:
    sys.exit('Unexpected contract admin')
if state['wasm'] != hashlib.sha256(pathlib.Path(sys.argv[3]).read_bytes()).hexdigest():
    sys.exit('Existing Testnet contract differs from local Wasm')
PY
    echo "$id"
}

has_field() {
    python3 -c 'import json,sys; sys.exit(sys.argv[1] not in json.load(sys.stdin))' "$2" <"$work/$1"
}

invoke() {
    local id=$1
    shift
    stellar contract invoke --network testnet --source "$identity" --id "$id" -- "$@"
}

verifier=$(deploy reclaim-verifier)
policy=$(deploy compliance-policy)
escrow=$(deploy zktls-escrow)
if ! has_field "$verifier" Witnesses; then
    invoke "$verifier" initialize --admin "$admin" --initial-witnesses "[\"$witness\"]" --max-claim-age-secs 1800
fi
if ! has_field "$verifier" AuthorizedEscrow; then
    invoke "$verifier" set_authorized_escrow --escrow "$escrow"
fi
if ! has_field "$policy" AuthorizedEscrow; then
    invoke "$policy" initialize --admin "$admin" --escrow "$escrow"
fi
if ! has_field "$escrow" Contracts; then
    invoke "$escrow" init --admin "$admin" --usdc-token "$usdc" --verifier "$verifier" \
        --compliance "$policy" --reflector-oracle "$oracle"
fi

for id in "$verifier" "$policy" "$escrow"; do
    read_instance "$id"
done

python3 - "$work" "$admin" "$verifier" "$policy" "$escrow" "$usdc" "$oracle" "$witness" <<'PY'
import json, sys
from pathlib import Path
work, admin, verifier, policy, escrow, usdc, oracle, witness = sys.argv[1:]

def check(contract, **expected):
    state = json.loads((Path(work) / contract).read_text())
    for key, value in expected.items():
        if state.get(key) != value:
            sys.exit(f'{contract}: unexpected value for {key}')
    return state

registry = check(verifier, AuthorizedEscrow=escrow, MaxClaimAgeSecs=1800)
if witness not in registry['Witnesses']:
    sys.exit('Reclaim witness is missing')
check(policy, AuthorizedEscrow=escrow, Caps=[1_000_000_000, 5_000_000_000])
config = check(escrow, Contracts=dict(compliance=policy, verifier=verifier, usdc=usdc))
eur = config['OraclePair.EUR']
if eur['oracle'] != oracle or not eur['is_usd_per_unit'] or eur['asset_symbol'] != 'EUR':
    sys.exit('Unexpected EUR feed')
print(f'reclaim-verifier: witness=0x{witness} max_age=1800 escrow={escrow}')
print(f'compliance-policy: caps=[1000000000,5000000000] escrow={escrow}')
print(f'zktls-escrow: verifier={verifier} compliance={policy} usdc={usdc} EUR={oracle}')
metadata = dict(network='testnet', deployer=admin, contracts={
    'reclaim-verifier': verifier, 'compliance-policy': policy, 'zktls-escrow': escrow,
}, usdc_sac=usdc, reflector_oracle=oracle, reclaim_witness='0x' + witness)
path = Path('deployments/testnet.json')
path.parent.mkdir(exist_ok=True)
temp = path.with_suffix('.json.tmp')
temp.write_text(json.dumps(metadata, indent=2) + '\n')
temp.replace(path)
PY

view() {
    local id=$1 result
    shift
    result=$(stellar contract invoke --network testnet --source "$admin" --id "$id" --send=no -- "$@")
    printf '%s => %s\n' "$1" "$result"
}

view "$verifier" is_claim_used --claim-id "$(printf '%064d' 0)"
view "$policy" get_remaining_24h_limit --user "$admin"
view "$escrow" get_active_buyer_intent --buyer "$escrow"
