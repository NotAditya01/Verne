use soroban_sdk::{crypto::Hash, Bytes, BytesN, Env};

use crate::{ClaimInfo, CompleteClaimData, SignedClaim, VerifierError};

pub fn identifier(env: &Env, info: &ClaimInfo) -> BytesN<32> {
    let mut raw = info.provider.clone();
    raw.push_back(b'\n');
    raw.append(&info.parameters);
    raw.push_back(b'\n');
    raw.append(&info.context);
    env.crypto().keccak256(&raw).to_bytes()
}

fn append_decimal(out: &mut Bytes, mut value: u64) {
    let mut decimal = [0; 20];
    let mut start = decimal.len();
    loop {
        start -= 1;
        decimal[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&decimal[start..]);
}

pub fn sign_data(env: &Env, claim: &CompleteClaimData) -> Result<Bytes, VerifierError> {
    let mut output = Bytes::from_slice(env, b"0x");
    let hex = b"0123456789abcdef";
    for byte in claim.identifier.to_array() {
        output.push_back(hex[(byte >> 4) as usize]);
        output.push_back(hex[(byte & 15) as usize]);
    }
    output.push_back(b'\n');

    if claim.owner.len() != 42 {
        return Err(VerifierError::MalformedClaimPayload);
    }
    for (index, byte) in claim.owner.iter().enumerate() {
        let lower = byte.to_ascii_lowercase();
        let valid = match index {
            0 => lower == b'0',
            1 => lower == b'x',
            _ => lower.is_ascii_hexdigit(),
        };
        if !valid {
            return Err(VerifierError::MalformedClaimPayload);
        }
        output.push_back(lower);
    }
    output.push_back(b'\n');
    append_decimal(&mut output, claim.timestamp_s);
    output.push_back(b'\n');
    append_decimal(&mut output, claim.epoch.into());
    Ok(output)
}

pub fn eip191_digest(env: &Env, message: &Bytes) -> Hash<32> {
    let mut payload = Bytes::from_slice(env, b"\x19Ethereum Signed Message:\n");
    append_decimal(&mut payload, message.len().into());
    payload.append(message);
    env.crypto().keccak256(&payload)
}

pub fn recover_witness(env: &Env, signed: &SignedClaim) -> Result<BytesN<20>, VerifierError> {
    use VerifierError::*;
    const HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b,
        0x20, 0xa0,
    ];
    let signature = signed.signature.to_array();
    let recovery_id = match signature[64] {
        0 | 27 => 0,
        1 | 28 => 1,
        _ => return Err(InvalidRecoveryId),
    };
    if signature[32..64] > HALF_ORDER[..] {
        return Err(HighSSignature);
    }
    let digest = eip191_digest(env, &sign_data(env, &signed.claim)?);
    let signature = BytesN::from_array(
        env,
        signature.first_chunk::<64>().ok_or(MalformedClaimPayload)?,
    );
    let public_key = env
        .crypto()
        .secp256k1_recover(&digest, &signature, recovery_id)
        .to_array();
    if public_key[0] != 4 {
        return Err(InvalidPublicKeyPrefix);
    }
    let hash = env
        .crypto()
        .keccak256(&Bytes::from_slice(env, &public_key[1..]))
        .to_bytes()
        .to_array();
    let mut address = [0; 20];
    address.copy_from_slice(&hash[12..]);
    Ok(BytesN::from_array(env, &address))
}
