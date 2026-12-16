use core::ops::Range;
use soroban_sdk::Bytes;

use crate::{VerifierError, WISE_URL};

const INVALID: VerifierError = VerifierError::MalformedClaimPayload;
type Result<T> = core::result::Result<T, VerifierError>;

pub struct WiseTransfer {
    pub id: Bytes,
    pub recipient: Bytes,
    pub paid_fiat_cents: i128,
    pub currency: Bytes,
    pub status: Bytes,
    pub reference: Bytes,
}

struct Json<'a> {
    input: &'a Bytes,
    pos: u32,
}

impl<'a> Json<'a> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos)
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        self.ws();
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        self.take(byte).then_some(()).ok_or(INVALID)
    }

    fn string(&mut self) -> Result<Range<u32>> {
        self.expect(b'"')?;
        let start = self.pos;
        loop {
            let byte = self.peek().ok_or(INVALID)?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(start..self.pos - 1),
                b'\\' => {
                    let escape = self.peek().ok_or(INVALID)?;
                    self.pos += 1;
                    match escape {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            for _ in 0..4 {
                                if !self.peek().is_some_and(|byte| byte.is_ascii_hexdigit()) {
                                    return Err(INVALID);
                                }
                                self.pos += 1;
                            }
                        }
                        _ => return Err(INVALID),
                    }
                }
                0..=31 => return Err(INVALID),
                _ => {}
            }
        }
    }

    fn digits(&mut self) -> Result<()> {
        let start = self.pos;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.pos += 1;
        }
        (start != self.pos).then_some(()).ok_or(INVALID)
    }

    fn number(&mut self) -> Result<Range<u32>> {
        self.ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        if self.peek() == Some(b'0') {
            self.pos += 1;
        } else {
            self.digits()?;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            self.digits()?;
        }
        Ok(start..self.pos)
    }

    fn skip(&mut self, depth: u8) -> Result<()> {
        if depth == 0 {
            return Err(INVALID);
        }
        self.ws();
        match self.peek().ok_or(INVALID)? {
            b'"' => {
                self.string()?;
            }
            b'{' => self.object(|json, _| json.skip(depth - 1))?,
            b'[' => {
                self.pos += 1;
                if !self.take(b']') {
                    loop {
                        self.skip(depth - 1)?;
                        if self.take(b']') {
                            break;
                        }
                        self.expect(b',')?;
                    }
                }
            }
            byte @ (b't' | b'f' | b'n') => {
                let literal: &[u8] = match byte {
                    b't' => b"true",
                    b'f' => b"false",
                    _ => b"null",
                };
                for &byte in literal {
                    if self.peek() != Some(byte) {
                        return Err(INVALID);
                    }
                    self.pos += 1;
                }
            }
            _ => {
                self.number()?;
            }
        }
        Ok(())
    }

    fn object(&mut self, mut field: impl FnMut(&mut Self, Range<u32>) -> Result<()>) -> Result<()> {
        self.expect(b'{')?;
        if self.take(b'}') {
            return Ok(());
        }
        loop {
            let key = self.string()?;
            if key
                .clone()
                .any(|index| self.input.get(index) == Some(b'\\'))
            {
                return Err(INVALID);
            }
            self.expect(b':')?;
            field(self, key)?;
            if self.take(b'}') {
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    fn finish(&mut self) -> Result<()> {
        self.ws();
        self.peek().is_none().then_some(()).ok_or(INVALID)
    }

    fn eq(&self, span: &Range<u32>, expected: &[u8]) -> bool {
        span.len() == expected.len()
            && span
                .clone()
                .zip(expected)
                .all(|(index, &byte)| self.input.get(index) == Some(byte))
    }

    fn plain(&self, span: Range<u32>) -> Result<Bytes> {
        if span
            .clone()
            .any(|index| self.input.get(index) == Some(b'\\'))
        {
            return Err(INVALID);
        }
        Ok(self.input.slice(span))
    }
}

fn unique<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.is_some() {
        return Err(INVALID);
    }
    *slot = Some(value);
    Ok(())
}

fn canonical_id(id: &Bytes) -> bool {
    !id.is_empty() && id.get(0) != Some(b'0') && id.iter().all(|byte| byte.is_ascii_digit())
}

pub fn parse_fiat_cents(input: &Bytes) -> Result<i128> {
    let mut cents = 0i128;
    let mut whole_digits = 0;
    let mut fraction_digits = 0;
    let mut fraction = false;
    for byte in input.iter() {
        match byte {
            b'0'..=b'9' => {
                if fraction {
                    fraction_digits += 1;
                    if fraction_digits > 2 {
                        return Err(INVALID);
                    }
                } else {
                    whole_digits += 1;
                }
                cents = cents
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(i128::from(byte - b'0')))
                    .ok_or(INVALID)?;
            }
            b'.' if !fraction && whole_digits > 0 => fraction = true,
            _ => return Err(INVALID),
        }
    }
    if whole_digits == 0 || (fraction && fraction_digits == 0) {
        return Err(INVALID);
    }
    cents
        .checked_mul(10i128.pow(2 - fraction_digits))
        .ok_or(INVALID)
}

const WISE_FIELDS: [&[u8]; 6] = [
    b"id",
    b"targetAccount",
    b"targetValue",
    b"targetCurrency",
    b"status",
    b"reference",
];
const CLAIM_FIELDS: [&[u8]; 6] = [
    b"tx_id",
    b"recipient",
    b"amount",
    b"currency",
    b"status",
    b"reference",
];

fn transfer_fields(json: &mut Json<'_>, extracted: bool) -> Result<WiseTransfer> {
    let keys = if extracted { CLAIM_FIELDS } else { WISE_FIELDS };
    let mut values = [const { None }; 6];
    json.object(|json, key| {
        let Some(index) = keys.iter().position(|name| json.eq(&key, name)) else {
            return if extracted {
                Err(INVALID)
            } else {
                json.skip(16)
            };
        };
        let span = if !extracted && index < 3 {
            json.number()?
        } else {
            json.string()?
        };
        unique(&mut values[index], json.plain(span)?)
    })?;
    let [Some(id), Some(recipient), Some(amount), Some(currency), Some(status), Some(reference)] =
        values
    else {
        return Err(INVALID);
    };
    if !canonical_id(&id) || !canonical_id(&recipient) {
        return Err(INVALID);
    }
    Ok(WiseTransfer {
        id,
        recipient,
        paid_fiat_cents: parse_fiat_cents(&amount)?,
        currency,
        status,
        reference,
    })
}

/// Extracts top-level Wise response fields without heap allocation or string searching.
pub fn parse_wise_transfer(input: &Bytes) -> Result<WiseTransfer> {
    let mut json = Json { input, pos: 0 };
    let transfer = transfer_fields(&mut json, false)?;
    json.finish()?;
    Ok(transfer)
}

pub fn parse_claim_context(input: &Bytes) -> Result<WiseTransfer> {
    let mut json = Json { input, pos: 0 };
    let mut transfer = None;
    let mut message = None;
    json.object(|json, key| {
        if json.eq(&key, b"extractedParameters") {
            unique(&mut transfer, transfer_fields(json, true)?)
        } else if json.eq(&key, b"contextMessage") {
            let span = json.string()?;
            if span
                .into_iter()
                .any(|index| matches!(json.input.get(index), Some(b'{' | b'\\')))
            {
                return Err(INVALID);
            }
            unique(&mut message, ())
        } else {
            json.skip(16)
        }
    })?;
    json.finish()?;
    transfer.ok_or(INVALID)
}

// Check the attested extraction policy before trusting the named captures.
pub fn wise_url_id(input: &Bytes) -> Result<Bytes> {
    let mut json = Json { input, pos: 0 };
    let mut url = None;
    let mut method = None;
    let mut matches = None;
    let mut body = None;
    json.object(|json, key| {
        if json.eq(&key, b"url") {
            let span = json.string()?;
            unique(&mut url, json.plain(span)?)
        } else if json.eq(&key, b"method") {
            let span = json.string()?;
            if !json.eq(&span, b"GET") {
                return Err(INVALID);
            }
            unique(&mut method, ())
        } else if json.eq(&key, b"body") {
            if !json.string()?.is_empty() {
                return Err(INVALID);
            }
            unique(&mut body, ())
        } else if json.eq(&key, b"responseMatches") {
            json.expect(b'[')?;
            for (index, pattern) in include_str!("wise-response-matches.txt")
                .lines()
                .enumerate()
            {
                if index != 0 {
                    json.expect(b',')?;
                }
                let mut kind = None;
                let mut value = None;
                json.object(|json, key| {
                    let span = json.string()?;
                    if json.eq(&key, b"type") && json.eq(&span, b"regex") {
                        unique(&mut kind, ())
                    } else if json.eq(&key, b"value")
                        && regex_matches(json.input, span, pattern.as_bytes())
                    {
                        unique(&mut value, ())
                    } else {
                        Err(INVALID)
                    }
                })?;
                if kind.is_none() || value.is_none() {
                    return Err(INVALID);
                }
            }
            json.expect(b']')?;
            unique(&mut matches, ())
        } else if json.eq(&key, b"geoLocation")
            || json.eq(&key, b"responseRedactions")
            || json.eq(&key, b"headers")
            || json.eq(&key, b"paramValues")
        {
            // The Day 1 prover supplies no overrides or custom redaction selectors.
            if !json.take(b'[') {
                return Err(INVALID);
            }
            json.expect(b']')
        } else {
            Err(INVALID)
        }
    })?;
    json.finish()?;
    let url = url.ok_or(VerifierError::InvalidProviderUrl)?;
    if WISE_URL
        .iter()
        .enumerate()
        .any(|(index, byte)| url.get(index as u32) != Some(*byte))
    {
        return Err(VerifierError::InvalidProviderUrl);
    }
    let id = url.slice(WISE_URL.len() as u32..);
    if !canonical_id(&id) {
        return Err(VerifierError::InvalidProviderUrl);
    }
    method.ok_or(INVALID)?;
    matches.ok_or(INVALID)?;
    Ok(id)
}

fn regex_matches(input: &Bytes, span: Range<u32>, pattern: &[u8]) -> bool {
    let mut encoded = span.filter_map(|index| input.get(index));
    for &byte in pattern {
        if matches!(byte, b'"' | b'\\') && encoded.next() != Some(b'\\') {
            return false;
        }
        if encoded.next() != Some(byte) {
            return false;
        }
    }
    encoded.next().is_none()
}
