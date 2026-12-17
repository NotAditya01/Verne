import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { ReclaimClient } from '@reclaimprotocol/zk-fetch';
import { hashMessage, keccak256, toUtf8Bytes, verifyMessage } from 'ethers';

const wise = 'https://api.wise-sandbox.com';
const reference = 'ORD-1';
const expectedWitness = '0x244897572368eadf65bfbc5aec98d8e5443a9072';
const core = new URL('../crates/soroban-reclaim-core/', import.meta.url);

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error('Missing ' + name + ' in .env.local');
  return value;
}

function positiveId(value, name) {
  if (!/^[1-9][0-9]*$/.test(String(value)) || !Number.isSafeInteger(Number(value))) {
    throw new Error(name + ' must be a positive safe integer');
  }
  return Number(value);
}

async function main() {
  const token = required('WISE_API_TOKEN');
  const appId = required('RECLAIM_APP_ID');
  const appSecret = required('RECLAIM_APP_SECRET');
  const recipient = positiveId(required('WISE_TARGET_ACCOUNT'), 'WISE_TARGET_ACCOUNT');
  const sourceCurrency = process.env.WISE_SOURCE_CURRENCY || 'USD';
  const targetCurrency = process.env.WISE_TARGET_CURRENCY || 'EUR';
  const amount = process.env.WISE_TARGET_AMOUNT || '46.50';
  if (!/^[A-Z]{3}$/.test(sourceCurrency) || !/^(EUR|USD)$/.test(targetCurrency)
      || !/^[0-9]+(?:\.[0-9]{1,2})?$/.test(amount) || !Number.isFinite(+amount) || +amount <= 0) {
    throw new Error('Invalid Wise currency or target amount');
  }
  const headers = { Authorization: 'Bearer ' + token, Accept: 'application/json' };
  async function request(path, method = 'GET', body) {
    const response = await fetch(wise + path, {
      method,
      headers: body === undefined ? headers : { ...headers, 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) throw new Error('Wise ' + method + ' ' + path + ' returned HTTP ' + response.status);
    return response;
  }

  let profile = process.env.WISE_PROFILE_ID;
  if (!profile) {
    const profiles = await (await request('/v2/profiles')).json();
    if (profiles.length !== 1) throw new Error('Set WISE_PROFILE_ID to select a Wise Sandbox profile');
    profile = profiles[0].id;
  }
  profile = positiveId(profile, 'WISE_PROFILE_ID');
  const quote = await (await request('/v3/profiles/' + profile + '/quotes', 'POST', {
    sourceCurrency,
    targetCurrency,
    targetAmount: Number(amount),
    targetAccount: recipient,
  })).json();
  if (typeof quote.id !== 'string' || !quote.id) throw new Error('Wise quote has no ID');
  const transfer = await (await request('/v1/transfers', 'POST', {
    targetAccount: recipient,
    quoteUuid: quote.id,
    customerTransactionId: randomUUID(),
    details: { reference },
  })).json();
  const id = positiveId(transfer.id, 'Wise transfer ID');
  const funding = await (await request('/v3/profiles/' + profile + '/transfers/' + id + '/payments', 'POST', {
    type: 'BALANCE',
  })).json();
  if (funding.status !== 'COMPLETED') throw new Error('Wise Sandbox transfer funding returned ' + funding.status);
  for (const status of ['processing', 'funds_converted', 'outgoing_payment_sent']) {
    await request('/v1/simulation/transfers/' + id + '/' + status);
    await delay(5_000);
  }
  const path = '/v1/transfers/' + id;
  const receipt = await (await request(path)).json();
  if (receipt.id !== id || receipt.targetAccount !== recipient || receipt.targetValue !== Number(amount)
      || receipt.targetCurrency !== targetCurrency || receipt.status !== 'outgoing_payment_sent'
      || (receipt.reference ?? receipt.details?.reference) !== reference) {
    throw new Error('Wise Sandbox receipt did not match the requested transfer');
  }

  const patterns = (await readFile(new URL('src/wise-response-matches.txt', core), 'utf8')).trimEnd().split(/\r?\n/);
  const client = new ReclaimClient(appId, appSecret);
  let proof;
  try {
    proof = await client.zkFetch(wise + path, {
      method: 'GET',
      useTee: false,
      context: { contextAddress: '0x' + '0'.repeat(40), contextMessage: reference },
    }, {
      headers,
      responseMatches: patterns.map(value => ({ type: 'regex', value })),
    });
  } catch {
    throw new Error('Reclaim zkFetch failed for Wise Sandbox transfer ' + id);
  }
  const claim = proof?.claimData;
  if (!claim || !proof.signatures?.length) throw new Error('Reclaim returned an unsigned proof');
  const { provider, parameters, context, timestampS, epoch } = claim;
  const owner = claim.owner.toLowerCase();
  const identifier = keccak256(toUtf8Bytes([provider, parameters, context].join('\n')));
  if (identifier !== claim.identifier.toLowerCase()) throw new Error('Reclaim ClaimInfo identifier mismatch');
  const signData = [identifier, owner, timestampS, epoch].join('\n');
  const signatures = proof.signatures.map(signature => ({
    signature,
    witness: verifyMessage(signData, signature).toLowerCase(),
  }));
  const { signature, witness } = signatures.find(entry => entry.witness === expectedWitness) ?? signatures[0];
  const extracted = JSON.parse(context).extractedParameters;
  if (extracted?.tx_id !== String(id) || extracted.recipient !== String(recipient)
      || Number(extracted.amount) !== Number(amount) || extracted.currency !== targetCurrency
      || extracted.status !== 'outgoing_payment_sent' || extracted.reference !== reference) {
    throw new Error('Signed Wise captures did not match the sandbox receipt');
  }

  const fixture = {
    claim_info: { provider, parameters, context },
    signed_claim: {
      claim: { identifier, owner, timestamp_s: timestampS, epoch },
      signature,
    },
    expected_identifier_hex: identifier,
    expected_sign_data_utf8: signData,
    expected_eip191_digest_hex: hashMessage(signData),
    recovered_witness_address: witness,
  };
  const output = new URL('fixtures/golden_wise_proof.json', core);
  await mkdir(new URL('fixtures/', core), { recursive: true });
  await writeFile(output, JSON.stringify(fixture, null, 2) + '\n', { mode: 0o600 });
  for (const field of ['expected_identifier_hex', 'expected_sign_data_utf8', 'expected_eip191_digest_hex', 'recovered_witness_address']) {
    console.log(field + '=' + fixture[field]);
  }
  if (witness !== expectedWitness) console.error('Recovered witness differs from the blueprint witness ' + expectedWitness);
  process.exit(0);
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
