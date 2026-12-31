//! Proton v4 cryptography: SRP-6a proofs, Ed25519/X25519 key conversion and
//! certificate validation.
//!
//! Protocol/algorithm reference: ProtonMail/go-srp, commit
//! d323688777afbb6265d8bc4a51419991a24630ca, srp.go/hash.go (MIT).
//!
//! Copyright (c) 2019 Proton Technologies AG
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in
//! all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
//! THE SOFTWARE.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use boringtun::x25519::{PublicKey as WgPublicKey, StaticSecret as WgStaticSecret};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use std::sync::{Mutex, OnceLock};
use subtle::ConstantTimeEq;
use x509_parser::prelude::*;
use zeroize::Zeroizing;

pub const GROUP_BYTES: usize = 256;
const MODULUS_KEY: [u8; 32] = [
    0x16, 0xea, 0xd6, 0x5d, 0x7c, 0x23, 0x4d, 0xe9, 0xaa, 0x8c, 0x3e, 0xc2, 0x5e, 0x35, 0xd5, 0xc8,
    0xa7, 0xf4, 0xa1, 0xfe, 0xe7, 0xf4, 0x2b, 0x66, 0x2f, 0xcb, 0xfd, 0x7a, 0x79, 0x33, 0x82, 0x01,
];
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const PKCS8_PREFIX: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub const MAX_CERTIFICATE_BYTES: usize = 48 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("unsupported_srp_version")]
    UnsupportedVersion,
    #[error("unsupported_srp_password")]
    UnsupportedPassword,
    #[error("invalid_srp_parameters")]
    Parameters,
    #[error("invalid_srp_modulus_signature")]
    ModulusSignature,
    #[error("invalid_srp_server_proof")]
    ServerProof,
    #[error("crypto_unavailable")]
    Unavailable,
    #[error("invalid_proton_key")]
    Key,
    #[error("invalid_proton_certificate")]
    Certificate,
    #[error("proton_certificate_key_mismatch")]
    CertificateKey,
    #[error("proton_certificate_time_mismatch")]
    CertificateTime,
    #[error("proton_certificate_expired_or_not_yet_valid")]
    CertificateExpired,
    #[error("proton_certificate_refresh_due")]
    CertificateRefreshDue,
}

pub struct SrpProofs {
    client_ephemeral: Zeroizing<String>,
    client_proof: Zeroizing<String>,
    expected: Zeroizing<[u8; GROUP_BYTES]>,
}

impl fmt::Debug for SrpProofs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SrpProofs([redacted])")
    }
}

impl SrpProofs {
    pub fn generate(
        version: u32,
        password: &str,
        salt_b64: &str,
        signed_modulus: &str,
        server_ephemeral_b64: &str,
    ) -> Result<Self, CryptoError> {
        Self::generate_inner(
            version,
            password,
            salt_b64,
            signed_modulus,
            server_ephemeral_b64,
            None,
        )
    }

    /// Generate proofs with a caller-supplied random secret. Used by the
    /// official Proton go-srp test vectors and deterministic tests.
    pub fn generate_inner(
        version: u32,
        password: &str,
        salt_b64: &str,
        signed_modulus: &str,
        server_ephemeral_b64: &str,
        secret_le: Option<Zeroizing<[u8; GROUP_BYTES]>>,
    ) -> Result<Self, CryptoError> {
        if version != 4 {
            return Err(CryptoError::UnsupportedVersion);
        }
        if password.is_empty() || password.len() > 72 {
            return Err(CryptoError::UnsupportedPassword);
        }
        let modulus = signed_modulus_bytes(signed_modulus)?;
        validate_modulus(&modulus)?;
        let salt = decode_b64::<10>(salt_b64, CryptoError::Parameters)?;
        let server_bytes = decode_b64::<GROUP_BYTES>(server_ephemeral_b64, CryptoError::Parameters)?;
        let number = BigUint::from_bytes_le(&modulus);
        let minus_one = &number - BigUint::one();
        let remote = BigUint::from_bytes_le(&server_bytes);
        let one = BigUint::one();
        if !(remote > one && remote < minus_one) {
            return Err(CryptoError::Parameters);
        }
        let hashed = hash_password(password.as_bytes(), &salt, &modulus)?;
        let x = BigUint::from_bytes_le(&hashed[..]);
        let two = BigUint::from(2u32);
        let secret_bytes = match secret_le {
            Some(value) => value,
            None => Zeroizing::new(random_secret_le(&minus_one)?),
        };
        let secret = BigUint::from_bytes_le(&secret_bytes[..]);
        let lower = BigUint::from(4096u32);
        if !(secret > lower && secret < minus_one) {
            return Err(CryptoError::Parameters);
        }
        let client = two.modpow(&secret, &number);
        let client_le = to_le_fixed(&client);
        let scramble = expand_hash(&[&client_le[..], &server_bytes]);
        let u = BigUint::from_bytes_le(&scramble[..]);
        if u.is_zero() {
            return Err(CryptoError::Parameters);
        }
        let two_le = to_le_fixed(&two);
        let multiplier_hash = expand_hash(&[&two_le[..], &modulus]);
        let multiplier = BigUint::from_bytes_le(&multiplier_hash[..]) % &number;
        if !(multiplier > one && multiplier < minus_one) {
            return Err(CryptoError::Parameters);
        }
        let verifier = two.modpow(&x, &number);
        let multiplied = (&multiplier * &verifier) % &number;
        let base = (&remote + &number - &multiplied) % &number;
        if base.is_zero() || base == one || base == minus_one {
            return Err(CryptoError::Parameters);
        }
        // Fermat's theorem reduces the exponent modulo N-1; BigUint handles
        // the full ~4096-bit exponent directly.
        let exponent = &secret + &u * &x;
        let shared_int = base.modpow(&exponent, &number);
        let shared = to_le_fixed(&shared_int);
        let proof = expand_hash(&[&client_le[..], &server_bytes, &shared[..]]);
        let expected = expand_hash(&[&client_le[..], &proof[..], &shared[..]]);
        Ok(Self {
            client_ephemeral: Zeroizing::new(STANDARD.encode(&*client_le)),
            client_proof: Zeroizing::new(STANDARD.encode(proof.as_slice())),
            expected,
        })
    }

    pub fn client_ephemeral(&self) -> &str {
        &self.client_ephemeral
    }

    pub fn client_proof(&self) -> &str {
        &self.client_proof
    }

    pub fn verify_server_proof(&self, value: &str) -> Result<(), CryptoError> {
        let received = Zeroizing::new(decode_b64::<GROUP_BYTES>(value, CryptoError::ServerProof)?);
        if bool::from(received.as_slice().ct_eq(self.expected.as_slice())) {
            Ok(())
        } else {
            Err(CryptoError::ServerProof)
        }
    }
}

fn to_le_fixed(value: &BigUint) -> Zeroizing<[u8; GROUP_BYTES]> {
    let bytes = value.to_bytes_le();
    let mut output = Zeroizing::new([0u8; GROUP_BYTES]);
    let copy = bytes.len().min(GROUP_BYTES);
    output[..copy].copy_from_slice(&bytes[..copy]);
    output
}

fn decode_b64<const N: usize>(value: &str, failure: CryptoError) -> Result<[u8; N], CryptoError> {
    if value.len() != N.div_ceil(3) * 4 {
        return Err(failure);
    }
    let bytes = STANDARD.decode(value).map_err(|_| failure)?;
    if STANDARD.encode(&bytes) != value {
        return Err(failure);
    }
    bytes.try_into().map_err(|_| failure)
}

fn expand_hash(parts: &[&[u8]]) -> Zeroizing<[u8; GROUP_BYTES]> {
    let mut output = Zeroizing::new([0u8; GROUP_BYTES]);
    for suffix in 0u8..4 {
        let mut hash = Sha512::new();
        for part in parts {
            hash.update(part);
        }
        hash.update([suffix]);
        output[usize::from(suffix) * 64..usize::from(suffix + 1) * 64].copy_from_slice(&hash.finalize());
    }
    output
}

fn hash_password(
    password: &[u8],
    salt: &[u8; 10],
    modulus: &[u8; GROUP_BYTES],
) -> Result<Zeroizing<[u8; GROUP_BYTES]>, CryptoError> {
    let mut bcrypt_salt = [0u8; 16];
    bcrypt_salt[..10].copy_from_slice(salt);
    bcrypt_salt[10..].copy_from_slice(b"proton");
    let hashed =
        bcrypt::hash_with_salt(password, 10, bcrypt_salt).map_err(|_| CryptoError::Unavailable)?;
    let crypted = Zeroizing::new(hashed.format_for_version(bcrypt::Version::TwoY));
    Ok(expand_hash(&[crypted.as_bytes(), modulus]))
}

fn random_secret_le(minus_one: &BigUint) -> Result<[u8; GROUP_BYTES], CryptoError> {
    let lower = BigUint::from(4096u32);
    for _ in 0..128 {
        let mut bytes = Zeroizing::new([0u8; GROUP_BYTES]);
        getrandom::getrandom(&mut *bytes).map_err(|_| CryptoError::Unavailable)?;
        let value = BigUint::from_bytes_le(&bytes[..]);
        if value > lower && value < *minus_one {
            return Ok(*bytes);
        }
    }
    Err(CryptoError::Unavailable)
}

fn is_probable_prime(n: &BigUint) -> bool {
    let zero = BigUint::zero();
    let one = BigUint::one();
    let two = BigUint::from(2u32);
    if n <= &one {
        return false;
    }
    if n == &two {
        return true;
    }
    if (n % 2u32).is_zero() {
        return false;
    }
    for p in [3u32, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let bp = BigUint::from(p);
        if n == &bp {
            return true;
        }
        if (n % &bp).is_zero() {
            return false;
        }
    }
    // Write n - 1 = d * 2^s
    let mut d = n - &one;
    let mut s = 0u32;
    while (&d & &one).is_zero() {
        d >>= 1;
        s += 1;
    }
    for base in [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29] {
        let a = BigUint::from(base);
        if a >= *n {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one || x == n - &one {
            continue;
        }
        let mut witness = true;
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n - &one {
                witness = false;
                break;
            }
            if x == zero {
                return false;
            }
        }
        if witness {
            return false;
        }
    }
    true
}

fn validate_modulus(modulus: &[u8; GROUP_BYTES]) -> Result<(), CryptoError> {
    static VALIDATED: OnceLock<Mutex<Vec<[u8; GROUP_BYTES]>>> = OnceLock::new();
    if modulus[GROUP_BYTES - 1] & 0x80 == 0 || modulus[0] % 8 != 3 {
        return Err(CryptoError::Parameters);
    }
    let cache = VALIDATED.get_or_init(|| Mutex::new(Vec::new()));
    if cache
        .lock()
        .map_err(|_| CryptoError::Unavailable)?
        .contains(modulus)
    {
        return Ok(());
    }
    let number = BigUint::from_bytes_le(modulus);
    let minus_one = &number - BigUint::one();
    let half = &minus_one >> 1;
    if !is_probable_prime(&half) {
        return Err(CryptoError::Parameters);
    }
    let two = BigUint::from(2u32);
    if two.modpow(&half, &number) != minus_one {
        return Err(CryptoError::Parameters);
    }
    let mut cache = cache.lock().map_err(|_| CryptoError::Unavailable)?;
    if cache.len() < 8 {
        cache.push(*modulus);
    }
    Ok(())
}

pub fn signed_modulus_bytes(value: &str) -> Result<[u8; GROUP_BYTES], CryptoError> {
    let failure = CryptoError::ModulusSignature;
    if value.len() > 8192 {
        return Err(failure);
    }
    let normalized = value.replace("\r\n", "\n");
    let normalized = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let lines: Vec<_> = normalized.split('\n').collect();
    if lines.len() < 11
        || lines[..3] != ["-----BEGIN PGP SIGNED MESSAGE-----", "Hash: SHA256", ""]
        || lines[4] != "-----BEGIN PGP SIGNATURE-----"
        || lines.last() != Some(&"-----END PGP SIGNATURE-----")
    {
        return Err(failure);
    }
    let modulus = decode_b64::<GROUP_BYTES>(lines[3], failure)?;
    let mut start = 5;
    while start < lines.len() && !lines[start].is_empty() {
        if start > 13
            || !(lines[start].starts_with("Version: ") || lines[start].starts_with("Comment: "))
            || !lines[start].bytes().all(|b| (32..=126).contains(&b))
        {
            return Err(failure);
        }
        start += 1;
    }
    start += 1;
    let crc_index = lines.len().checked_sub(2).ok_or(failure)?;
    if start >= crc_index || !lines[crc_index].starts_with('=') {
        return Err(failure);
    }
    let encoded = lines[start..crc_index].join("");
    let packet = STANDARD.decode(encoded).map_err(|_| failure)?;
    let checksum = decode_b64::<3>(&lines[crc_index][1..], failure)?;
    if crc24(&packet) != checksum {
        return Err(failure);
    }
    let body = signature_packet(&packet)?;
    if body.len() < 10 || body[..4] != [4, 1, 22, 8] {
        return Err(failure);
    }
    let hashed_end = 6 + usize::from(u16::from_be_bytes([body[4], body[5]]));
    if hashed_end + 2 > body.len() {
        return Err(failure);
    }
    check_subpackets(&body[6..hashed_end])?;
    let unhashed_end =
        hashed_end + 2 + usize::from(u16::from_be_bytes([body[hashed_end], body[hashed_end + 1]]));
    if unhashed_end + 2 > body.len() {
        return Err(failure);
    }
    check_subpackets(&body[hashed_end + 2..unhashed_end])?;
    let mut hash = Sha256::new();
    hash.update(lines[3].as_bytes());
    hash.update(&body[..hashed_end]);
    hash.update([4, 255]);
    hash.update((hashed_end as u32).to_be_bytes());
    let digest = hash.finalize();
    if digest[..2] != body[unhashed_end..unhashed_end + 2] {
        return Err(failure);
    }
    let (r, next) = read_mpi(body, unhashed_end + 2)?;
    let (s, end) = read_mpi(body, next)?;
    if end != body.len() {
        return Err(failure);
    }
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r);
    signature[32..].copy_from_slice(&s);
    let key = VerifyingKey::from_bytes(&MODULUS_KEY).map_err(|_| failure)?;
    let sig = Signature::from_bytes(&signature);
    key.verify_strict(&digest, &sig).map_err(|_| failure)?;
    Ok(modulus)
}

fn crc24(value: &[u8]) -> [u8; 3] {
    let mut crc = 0xb704ce_u32;
    for byte in value {
        crc ^= u32::from(*byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x1000000 != 0 {
                crc ^= 0x1864cfb;
            }
        }
    }
    let bytes = crc.to_be_bytes();
    [bytes[1], bytes[2], bytes[3]]
}

fn signature_packet(value: &[u8]) -> Result<&[u8], CryptoError> {
    let failure = CryptoError::ModulusSignature;
    if value.len() < 2 || value[0] != 0xc2 {
        return Err(failure);
    }
    let (length, offset) = match value[1] {
        n @ 0..=191 => (usize::from(n), 2),
        n @ 192..=223 if value.len() >= 3 => (
            ((usize::from(n) - 192) << 8) + usize::from(value[2]) + 192,
            3,
        ),
        255 if value.len() >= 6 => (
            u32::from_be_bytes([value[2], value[3], value[4], value[5]]) as usize,
            6,
        ),
        _ => return Err(failure),
    };
    if length != value.len() - offset {
        return Err(failure);
    }
    Ok(&value[offset..])
}

fn read_mpi(value: &[u8], offset: usize) -> Result<([u8; 32], usize), CryptoError> {
    let failure = CryptoError::ModulusSignature;
    if offset + 2 > value.len() {
        return Err(failure);
    }
    let bits = usize::from(u16::from_be_bytes([value[offset], value[offset + 1]]));
    let length = bits.div_ceil(8);
    let start = offset + 2;
    let end = start + length;
    if !(1..=256).contains(&bits)
        || end > value.len()
        || value[start] == 0
        || (length - 1) * 8 + 8 - value[start].leading_zeros() as usize != bits
    {
        return Err(failure);
    }
    let mut output = [0u8; 32];
    output[32 - length..].copy_from_slice(&value[start..end]);
    Ok((output, end))
}

fn check_subpackets(value: &[u8]) -> Result<(), CryptoError> {
    let mut offset = 0;
    while offset < value.len() {
        let length = usize::from(value[offset]);
        offset += 1;
        if !(1..192).contains(&length) || offset + length > value.len() {
            return Err(CryptoError::ModulusSignature);
        }
        let kind = value[offset];
        if kind & 0x80 != 0 && ![2, 16, 33].contains(&(kind & 0x7f)) {
            return Err(CryptoError::ModulusSignature);
        }
        offset += length;
    }
    Ok(())
}

pub struct KeyMaterial {
    seed: Zeroizing<[u8; 32]>,
    private: Zeroizing<[u8; 32]>,
    ed_public: [u8; 32],
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMaterial([redacted])")
    }
}

impl KeyMaterial {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| CryptoError::Unavailable)?;
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(seed);
        let signing = SigningKey::from_bytes(&seed);
        let ed_public = signing.verifying_key().to_bytes();
        let mut digest = Zeroizing::new([0u8; 64]);
        digest.copy_from_slice(&Sha512::digest(seed.as_slice()));
        let mut private = Zeroizing::new([0u8; 32]);
        private.copy_from_slice(&digest[..32]);
        private[0] &= 248;
        private[31] &= 127;
        private[31] |= 64;
        let scalar = WgStaticSecret::from(*private);
        let public = WgPublicKey::from(&scalar).to_bytes();
        let converted = CompressedEdwardsY(ed_public)
            .decompress()
            .ok_or(CryptoError::Key)?
            .to_montgomery()
            .to_bytes();
        if !bool::from(converted.ct_eq(&public)) {
            return Err(CryptoError::Key);
        }
        Ok(Self {
            seed,
            private,
            ed_public,
        })
    }

    pub fn ed25519_seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn ed25519_public(&self) -> [u8; 32] {
        self.ed_public
    }

    pub fn wireguard_private(&self) -> &[u8; 32] {
        &self.private
    }

    pub fn wireguard_public(&self) -> [u8; 32] {
        let scalar = WgStaticSecret::from(*self.private);
        WgPublicKey::from(&scalar).to_bytes()
    }

    pub fn spki_pem(&self) -> String {
        let mut der = SPKI_PREFIX.to_vec();
        der.extend_from_slice(&self.ed_public);
        pem("PUBLIC KEY", &der)
    }

    pub fn pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let mut der = Zeroizing::new(PKCS8_PREFIX.to_vec());
        der.extend_from_slice(&*self.seed);
        der
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    let encoded = Zeroizing::new(STANDARD.encode(der));
    let mut result = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        result.extend(line.iter().map(|byte| char::from(*byte)));
        result.push('\n');
    }
    result.push_str(&format!("-----END {label}-----\n"));
    result
}

pub struct Certificate {
    pub pem: Zeroizing<String>,
    pub expiration_time: i64,
    pub refresh_time: i64,
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Certificate([redacted])")
    }
}

/// Verifies the leaf, key and API time binding. The issuing chain is not
/// independently authenticated here; the caller must have obtained this exact
/// response over the authenticated, certificate-checked Proton control API.
pub fn validate_certificate(
    value: &str,
    keys: &KeyMaterial,
    expiration_time: i64,
    refresh_time: i64,
    now: i64,
) -> Result<Certificate, CryptoError> {
    let certs = parse_certificates(value)?;
    let der = certs.first().ok_or(CryptoError::Certificate)?;
    let (rem, cert) = parse_x509_certificate(der).map_err(|_| CryptoError::Certificate)?;
    if !rem.is_empty() {
        return Err(CryptoError::Certificate);
    }
    let raw = &cert.public_key().subject_public_key.data;
    if raw.len() != 32 || !bool::from(raw.ct_eq(&keys.ed_public)) {
        return Err(CryptoError::CertificateKey);
    }
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if not_before > now || not_after <= now {
        return Err(CryptoError::CertificateExpired);
    }
    if not_after != expiration_time || refresh_time >= expiration_time {
        return Err(CryptoError::CertificateTime);
    }
    if not_before > refresh_time {
        return Err(CryptoError::CertificateTime);
    }
    if refresh_time <= now {
        return Err(CryptoError::CertificateRefreshDue);
    }
    Ok(Certificate {
        pem: Zeroizing::new(value.to_owned()),
        expiration_time,
        refresh_time,
    })
}

pub fn parse_certificates(pem: &str) -> Result<Vec<Vec<u8>>, CryptoError> {
    if pem.len() > MAX_CERTIFICATE_BYTES || !pem.is_ascii() {
        return Err(CryptoError::Certificate);
    }
    let normalized = pem.replace("\r\n", "\n");
    if normalized.contains('\r') {
        return Err(CryptoError::Certificate);
    }
    let mut remaining = normalized.trim();
    let mut result = Vec::new();
    while !remaining.is_empty() {
        if result.len() >= 8 {
            return Err(CryptoError::Certificate);
        }
        let body = remaining
            .strip_prefix("-----BEGIN CERTIFICATE-----\n")
            .ok_or(CryptoError::Certificate)?;
        let end = body.find("-----END CERTIFICATE-----").ok_or(CryptoError::Certificate)?;
        let encoded_lines = body[..end].strip_suffix('\n').ok_or(CryptoError::Certificate)?;
        if encoded_lines.lines().any(str::is_empty) {
            return Err(CryptoError::Certificate);
        }
        let encoded: String = encoded_lines.lines().collect();
        if encoded.is_empty()
            || !encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            return Err(CryptoError::Certificate);
        }
        let der = STANDARD.decode(&encoded).map_err(|_| CryptoError::Certificate)?;
        if STANDARD.encode(&der) != encoded || result.contains(&der) {
            return Err(CryptoError::Certificate);
        }
        result.push(der);
        let tail = &body[end + "-----END CERTIFICATE-----".len()..];
        if !tail.trim().is_empty() && !tail.starts_with('\n') {
            return Err(CryptoError::Certificate);
        }
        remaining = tail.trim();
    }
    if result.is_empty() {
        return Err(CryptoError::Certificate);
    }
    Ok(result)
}

/// Parse a PEM chain into owned DER certificates (for rustls client auth).
pub fn parse_certificate_der_list(pem: &str) -> Result<Vec<Vec<u8>>, CryptoError> {
    parse_certificates(pem)
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERTIFICATE: &str = r#"-----BEGIN CERTIFICATE-----
MIHuMIGhoAMCAQICAQEwBQYDK2VwMCExHzAdBgNVBAMMFnN5bnRoZXRpYy1vZmZs
aW5lLW9ubHkwHhcNMjYxMDE4MjM1OTAwWhcNMjYxMDIwMDAwMDAwWjAhMR8wHQYD
VQQDDBZzeW50aGV0aWMtb2ZmbGluZS1vbmx5MCowBQYDK2VwAyEA11qYAYKxCrfV
S/7TyWQHOg7hcvPapiMlrwIaaPcHURowBQYDK2VwA0EAF2WgL69Jpbkd+Swlq0Yx
jomTKNaxVlak9rgcNd3BuaLqMzV0wOBu0Za+i0voiAzhEh3amlZs5P6rzxO7aJ1X
CQ==
-----END CERTIFICATE-----
"#;
    const NOW: i64 = 1792368000;
    const EXPIRES: i64 = 1792454400;
    const REFRESH: i64 = 1792450800;
    const X_PRIVATE: &str = "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f";
    const X_PUBLIC: &str = "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e";
    const RFC_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const RFC_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    fn from_hex<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2);
        std::array::from_fn(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
    }

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/srp_v4.json")).unwrap()
    }

    fn from_be_hex_le_fixed<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2);
        let bytes: Vec<u8> = (0..N)
            .map(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let mut out = [0u8; N];
        for (i, b) in bytes.iter().rev().enumerate() {
            out[i] = *b;
        }
        out
    }

    fn official_proofs(password: &str) -> SrpProofs {
        let v = fixture();
        SrpProofs::generate_inner(
            4,
            password,
            v["salt"].as_str().unwrap(),
            v["signed_modulus"].as_str().unwrap(),
            v["server_ephemeral"].as_str().unwrap(),
            Some(Zeroizing::new(from_be_hex_le_fixed(
                v["client_secret_hex"].as_str().unwrap(),
            ))),
        )
        .unwrap()
    }

    #[test]
    fn proton_mit_full_srp_v4_proof_vector() {
        let v = fixture();
        let proofs = official_proofs(v["password"].as_str().unwrap());
        assert_eq!(proofs.client_proof(), v["client_proof"].as_str().unwrap());
        assert_eq!(STANDARD.decode(proofs.client_ephemeral()).unwrap().len(), GROUP_BYTES);
        proofs
            .verify_server_proof(v["server_proof"].as_str().unwrap())
            .unwrap();
        for wrong in [
            "",
            "invalid-sensitive-server-proof",
            &STANDARD.encode([0u8; GROUP_BYTES]),
        ] {
            assert_eq!(proofs.verify_server_proof(wrong), Err(CryptoError::ServerProof));
        }
        assert_eq!(format!("{proofs:?}"), "SrpProofs([redacted])");
    }

    #[test]
    fn incorrect_password_cannot_verify_official_server_proof() {
        let v = fixture();
        let proofs = official_proofs("synthetic-wrong-password");
        assert_eq!(
            proofs.verify_server_proof(v["server_proof"].as_str().unwrap()),
            Err(CryptoError::ServerProof)
        );
    }

    #[test]
    fn signed_modulus_authentication_rejects_tampering() {
        let v = fixture();
        let signed = v["signed_modulus"].as_str().unwrap();
        let expected = decode_b64::<GROUP_BYTES>(
            v["modulus"].as_str().unwrap(),
            CryptoError::Parameters,
        )
        .unwrap();
        assert_eq!(signed_modulus_bytes(signed).unwrap(), expected);
        for altered in [
            format!("{signed}private-trailing"),
            format!("private-leading{signed}"),
            signed.replace("SHA256", "SHA1"),
            signed.repeat(2),
            "x".repeat(8193),
        ] {
            assert_eq!(
                signed_modulus_bytes(&altered),
                Err(CryptoError::ModulusSignature)
            );
        }
    }

    #[test]
    fn key_material_matches_vectors() {
        let keys = KeyMaterial::from_seed(from_hex(RFC_SEED)).unwrap();
        assert_eq!(keys.ed25519_public(), from_hex::<32>(RFC_PUBLIC));
        assert_eq!(*keys.wireguard_private(), from_hex::<32>(X_PRIVATE));
        assert_eq!(keys.wireguard_public(), from_hex::<32>(X_PUBLIC));
    }

    #[test]
    fn certificate_leaf_key_and_time_binding() {
        let keys = KeyMaterial::from_seed(from_hex(RFC_SEED)).unwrap();
        let certificate = validate_certificate(CERTIFICATE, &keys, EXPIRES, REFRESH, NOW).unwrap();
        assert_eq!(certificate.expiration_time, EXPIRES);
        assert_eq!(certificate.refresh_time, REFRESH);
        assert_eq!(&*certificate.pem, CERTIFICATE);
        assert_eq!(format!("{certificate:?}"), "Certificate([redacted])");
        assert!(matches!(
            validate_certificate(
                CERTIFICATE,
                &KeyMaterial::from_seed([0; 32]).unwrap(),
                EXPIRES,
                REFRESH,
                NOW
            ),
            Err(CryptoError::CertificateKey)
        ));
        assert!(matches!(
            validate_certificate(CERTIFICATE, &keys, EXPIRES + 1, REFRESH, NOW),
            Err(CryptoError::CertificateTime)
        ));
        assert!(matches!(
            validate_certificate(CERTIFICATE, &keys, EXPIRES, NOW, NOW),
            Err(CryptoError::CertificateRefreshDue)
        ));
        for now in [NOW - 3600, EXPIRES, EXPIRES + 1] {
            assert!(matches!(
                validate_certificate(CERTIFICATE, &keys, EXPIRES, REFRESH, now),
                Err(CryptoError::CertificateExpired)
            ));
        }
        for value in [
            "private-invalid-pem".to_owned(),
            CERTIFICATE.repeat(2),
            format!("{CERTIFICATE}trailing"),
            "x".repeat(65537),
        ] {
            assert!(matches!(
                validate_certificate(&value, &keys, EXPIRES, REFRESH, NOW),
                Err(CryptoError::Certificate)
            ));
        }
        assert_eq!(parse_certificates(include_str!("vpn_ca.pem")).unwrap().len(), 2);
    }
}
