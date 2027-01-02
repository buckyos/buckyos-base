use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::clamp_integer;
use ed25519_dalek::{ed25519::signature::SignerMut, SigningKey};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::ToSocketAddrs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;
use tokio::net::UdpSocket;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

use crate::{DeviceDocument, DID};
use base64::prelude::BASE64_STANDARD_NO_PAD;
use base64::{
    engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use bip39::{Language, Mnemonic};
use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::key::Secp256k1;
use bitcoin::Network;
use hmac::{Hmac, Mac};
use log::*;
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use sysinfo::{Components, Disks, Networks, System};

#[derive(Error, Debug)]
pub enum NSError {
    #[error("Failed: {0}")]
    Failed(String),
    #[error("Invalid response")]
    InvalidData,
    #[error("Invalid did: {0}")]
    InvalidDID(String),
    #[error("{0} not found")]
    NotFound(String),
    /// DNS 查询的 NODATA:名字存在,但没有所查类型的记录。名字不存在(NXDOMAIN)
    /// 是 `NotFound`。
    #[error("no such record: {0}")]
    NoRecord(String),
    #[error("Disabled: {0}")]
    Disabled(String),
    #[error("decode txt record error")]
    DnsTxtEncodeError,
    #[error("forbidden")]
    Forbid,
    #[error("DNS protocl error: {0}")]
    DNSProtoError(String),
    #[error("Failed to serialize extra: {0}")]
    ReadLocalFileError(String),
    #[error("Failed to decode jwt {0}")]
    DecodeJWTError(String),
    #[error("Final Error: {0}")]
    FinalError(String),
    #[error("Invalid request param: {0}")]
    InvalidParam(String),
    #[error("Invalid state: {0}")]
    InvalidState(String),
    #[error("Owner conflict: {0}")]
    OwnerConflict(String),
    /// 收件箱投递(`commit_candidate_doc`)前的快速校验未通过(格式无法解析、`id`
    /// 与声明的 did 不一致等),没有产生任何写入。
    #[error("candidate document rejected: {0}")]
    UnverifiedCacheWriteRejected(String),
    /// 整次解析的有限预算耗尽(resolve-did 设计稿 §4 `ResolutionDeadlineExceeded`):
    /// 终止整次调用,不回退、不返回旧缓存冒充成功,也不声明 DID 不存在/禁用。
    #[error("resolution deadline exceeded: {0}")]
    DeadlineExceeded(String),
    /// 整次解析被调用方取消(设计稿 §4 `ResolutionCancelled`),同样终止整次调用。
    #[error("resolution cancelled: {0}")]
    Cancelled(String),
}

impl NSError {
    /// 终止类错误:预算耗尽或取消。调用链上任何一层都不得把它们转成可继续
    /// fallback 的 Unknown。
    pub fn is_termination(&self) -> bool {
        matches!(self, NSError::DeadlineExceeded(_) | NSError::Cancelled(_))
    }
}

pub type NSResult<T> = Result<T, NSError>;

pub fn is_did(identifier: &str) -> bool {
    if identifier.starts_with("did:") {
        let parts: Vec<&str> = identifier.split(':').collect();
        return parts.len() >= 3 && !parts[1].is_empty() && !parts[2].is_empty();
    }
    false
}

pub fn get_x_from_jwk(jwk: &jsonwebtoken::jwk::Jwk) -> NSResult<String> {
    let jwk_json =
        serde_json::to_value(jwk).map_err(|_| NSError::Failed("Invalid jwk".to_string()))?;
    let x = jwk_json
        .get("x")
        .ok_or(NSError::Failed("Invalid jwk".to_string()))?;
    let x_str = x.as_str().unwrap().to_string();
    Ok(x_str)
}

pub fn create_jwt_by_x(x: &str) -> NSResult<jsonwebtoken::jwk::Jwk> {
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": x,
    });
    serde_json::from_value(jwk).map_err(|_| NSError::Failed("Invalid jwk".to_string()))
}

pub fn get_x_from_jwk_string(jwk_string: &str) -> NSResult<String> {
    let jwk_json = serde_json::from_str::<serde_json::Value>(jwk_string)
        .map_err(|_| NSError::Failed("Invalid jwk".to_string()))?;
    let x = jwk_json
        .get("x")
        .ok_or(NSError::Failed("Invalid jwk".to_string()))?;
    let x_str = x.as_str().unwrap().to_string();
    Ok(x_str)
}

pub fn decode_jwt_claim_without_verify(jwt: &str) -> NSResult<serde_json::Value> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(NSError::Failed("parts.len != 3".to_string())); // JWT 应该由三个部分组成
    }
    let claims_part = parts[1];
    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_part)
        .map_err(|_| NSError::Failed("base64 decode error".to_string()))?;
    let claims_str = String::from_utf8(claims_bytes)
        .map_err(|_| NSError::Failed("String::from_utf8 error".to_string()))?;
    let claims: serde_json::Value = serde_json::from_str(claims_str.as_str())
        .map_err(|_| NSError::Failed("serde_json::from_str error".to_string()))?;

    Ok(claims)
}

pub fn decode_json_from_jwt_with_default_pk(
    jwt: &str,
    jwk: &jsonwebtoken::jwk::Jwk,
) -> NSResult<serde_json::Value> {
    let header: jsonwebtoken::Header = jsonwebtoken::decode_header(jwt)
        .map_err(|error| NSError::DecodeJWTError("JWT decode header error".to_string()))?;

    let public_key = DecodingKey::from_jwk(jwk).unwrap();
    let mut validation = Validation::new(header.alg);
    validation.validate_aud = false;

    let decoded_token = decode::<serde_json::Value>(jwt, &public_key, &validation)
        .map_err(|error| NSError::DecodeJWTError(format!("JWT decode error:{}", error)))?;

    let decoded_json = decoded_token
        .claims
        .as_object()
        .ok_or(NSError::DecodeJWTError("Invalid token".to_string()))?;

    let result_value = serde_json::Value::Object(decoded_json.clone());

    Ok(result_value)
}

pub fn decode_json_from_jwt_with_pk(
    jwt: &str,
    pk: &jsonwebtoken::DecodingKey,
) -> NSResult<serde_json::Value> {
    let header: jsonwebtoken::Header = jsonwebtoken::decode_header(jwt)
        .map_err(|error| NSError::DecodeJWTError("JWT decode header error".to_string()))?;

    let mut validation = Validation::new(header.alg);
    validation.validate_aud = false;

    let decoded_token = decode::<serde_json::Value>(jwt, pk, &validation)
        .map_err(|error| NSError::DecodeJWTError(format!("JWT decode error:{}", error)))?;

    let decoded_json = decoded_token
        .claims
        .as_object()
        .ok_or(NSError::DecodeJWTError("Invalid token".to_string()))?;

    let result_value = serde_json::Value::Object(decoded_json.clone());

    Ok(result_value)
}

fn build_pkcs8(private_key: &[u8]) -> Vec<u8> {
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    pkcs8.extend_from_slice(private_key);
    pkcs8
}

pub fn from_pkcs8(pkcs8: &[u8]) -> NSResult<[u8; 32]> {
    // Check if input has the minimum required length (16 bytes header + 32 bytes key)
    if pkcs8.len() < 48 {
        return Err(NSError::Failed("Invalid PKCS#8 data length".to_string()));
    }

    // Verify PKCS#8 header for Ed25519
    let expected_header = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];

    if &pkcs8[..16] != expected_header {
        return Err(NSError::Failed("Invalid PKCS#8 header".to_string()));
    }

    // Extract the 32-byte private key
    let mut private_key = [0u8; 32];
    private_key.copy_from_slice(&pkcs8[16..48]);

    Ok(private_key)
}

pub fn load_private_key(file_path: &Path) -> NSResult<EncodingKey> {
    let contents = std::fs::read_to_string(file_path).map_err(|err| {
        error!("read private key failed! {}", err);
        return NSError::ReadLocalFileError(file_path.to_string_lossy().to_string());
    })?;

    let private_key: EncodingKey =
        EncodingKey::from_ed_pem(contents.as_bytes()).map_err(|err| {
            error!("parse private key failed! {}", err);
            return NSError::ReadLocalFileError(format!("Failed to parse private key {}", err));
        })?;

    Ok(private_key)
}

//TODO: would use a PEM parser library
pub fn load_raw_private_key(file_path: &Path) -> NSResult<[u8; 48]> {
    // load from /etc/buckyos/node_private_key.toml
    let contents = std::fs::read_to_string(file_path).map_err(|err| {
        error!("read private key failed! {}", err);
        return NSError::ReadLocalFileError(file_path.to_string_lossy().to_string());
    })?;

    let start_pos = contents.find("-----BEGIN PRIVATE KEY-----");
    let end_pos = contents.find("-----END PRIVATE KEY-----");
    if start_pos.is_none() || end_pos.is_none() {
        return Err(NSError::Failed("Invalid private key".to_string()));
    }
    let start_pos = start_pos.unwrap() + "-----BEGIN PRIVATE KEY-----".len();
    let end_pos = end_pos.unwrap();
    let mut b64content = contents[start_pos..end_pos].to_string();
    let b64content = b64content.trim();
    let private_key_bytes = STANDARD
        .decode(b64content)
        .map_err(|err| NSError::Failed(format!("base64 decode error:{}", err)))?;

    //from_pkcs8(&private_key_bytes)
    Ok(private_key_bytes.try_into().unwrap())
}

// ---------- Deterministic Ed25519 from mnemonic (BIP39 + SLIP-0010) ----------

const HARDENED_OFFSET: u32 = 0x8000_0000;
// Custom, non-coin purpose to avoid conflicts with SLIP-44 coin paths.
// Path: m/9777'/0'/{index}'
const BUC_KEY_PURPOSE: u32 = 9777;
const BUC_KEY_COIN: u32 = 0;

type HmacSha512 = Hmac<Sha512>;

pub fn generate_buckyos_mnemonic() -> NSResult<String> {
    let mut entropy = [0u8; 16];
    OsRng.fill_bytes(&mut entropy);
    Mnemonic::from_entropy_in(Language::English, &entropy)
        .map(|mnemonic| mnemonic.to_string())
        .map_err(|e| NSError::Failed(format!("Failed to generate mnemonic: {}", e)))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct BuckyMnemonicKey {
    pub private_key_pem: String,
    pub public_jwk: serde_json::Value,
    pub did: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvmMnemonicKey {
    pub derivation_path: String,
    /// Sensitive secp256k1 private key bytes encoded as 64 lowercase hex chars, without a 0x prefix.
    pub private_key_hex: String,
    /// 65-byte uncompressed public key encoded as lowercase hex, including the 0x04 prefix byte.
    pub public_key_uncompressed_hex: String,
    /// 33-byte compressed public key encoded as lowercase hex.
    pub public_key_compressed_hex: String,
    pub address: String,
}

fn seed_from_mnemonic(mnemonic: &str, passphrase: Option<&str>) -> NSResult<[u8; 64]> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, mnemonic)
        .map_err(|e| NSError::InvalidParam(format!("Invalid mnemonic: {}", e)))?;
    Ok(mnemonic.to_seed(passphrase.unwrap_or("")))
}

fn slip10_master_key(seed: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut mac =
        HmacSha512::new_from_slice(b"ed25519 seed").expect("HMAC can take key of any size");
    mac.update(seed);
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    (key, chain_code)
}

fn slip10_derive_hardened(
    parent_key: [u8; 32],
    parent_cc: [u8; 32],
    index: u32,
) -> ([u8; 32], [u8; 32]) {
    let i = index | HARDENED_OFFSET;
    let mut mac = HmacSha512::new_from_slice(&parent_cc).expect("HMAC can take key of any size");
    // data = 0x00 || key || ser32(i)
    mac.update(&[0u8]);
    mac.update(&parent_key);
    mac.update(&i.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);
    (key, chain_code)
}

fn slip10_derive_ed25519(seed: &[u8], path: &[u32]) -> ([u8; 32], [u8; 32]) {
    let (mut key, mut cc) = slip10_master_key(seed);
    for &segment in path {
        let (k, c) = slip10_derive_hardened(key, cc, segment);
        key = k;
        cc = c;
    }
    (key, cc)
}

fn derive_ed25519_key_pair_from_seed(seed: &[u8], index: u32) -> (String, serde_json::Value) {
    // Derive using SLIP-0010 Ed25519 on a custom purpose path to avoid coin conflicts.
    // Path: m/9777'/0'/{index}'
    let path = [BUC_KEY_PURPOSE, BUC_KEY_COIN, index];
    let (sk32, _cc) = slip10_derive_ed25519(seed, &path);

    // Build ed25519 signing key from 32-byte secret
    let signing_key = SigningKey::from_bytes(&sk32);

    // Prepare PEM (PKCS#8 constructed as existing helper does)
    let pkcs8_bytes = build_pkcs8(&sk32);
    let private_key_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(&pkcs8_bytes)
    );

    // Prepare public key JWK consistent with existing utilities
    let public_key_jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);

    (private_key_pem, public_key_jwk)
}

pub fn derive_bucky_key_from_mnemonic(
    mnemonic: &str,
    passphrase: Option<&str>,
    index: u32,
) -> NSResult<BuckyMnemonicKey> {
    let seed = seed_from_mnemonic(mnemonic, passphrase)?;
    let (private_key_pem, public_jwk) = derive_ed25519_key_pair_from_seed(&seed, index);
    let did = get_device_did_from_ed25519_jwk(&public_jwk)?;

    Ok(BuckyMnemonicKey {
        private_key_pem,
        public_jwk,
        did,
    })
}

pub fn generate_ed25519_key_pair_from_mnemonic(
    mnemonic: &str,
    passphrase: Option<&str>,
    index: u32,
) -> NSResult<(String, serde_json::Value)> {
    let derived = derive_bucky_key_from_mnemonic(mnemonic, passphrase, index)?;
    let private_key_pem = derived.private_key_pem;
    let public_key_jwk = derived.public_jwk;
    Ok((private_key_pem, public_key_jwk))
}

pub fn evm_derivation_path(index: u32) -> String {
    format!("m/44'/60'/0'/0/{index}")
}

pub fn derive_evm_key_from_mnemonic(
    mnemonic: &str,
    passphrase: Option<&str>,
    index: u32,
) -> NSResult<EvmMnemonicKey> {
    let seed = seed_from_mnemonic(mnemonic, passphrase)?;
    let secp = Secp256k1::new();
    let master_xprv = Xpriv::new_master(Network::Bitcoin, &seed)
        .map_err(|e| NSError::Failed(format!("EVM master key derivation failed: {}", e)))?;
    let path = evm_derivation_path(index);
    let derivation_path: DerivationPath = path
        .parse()
        .map_err(|e| NSError::InvalidParam(format!("Invalid EVM derivation path: {}", e)))?;
    let child_prv = master_xprv
        .derive_priv(&secp, &derivation_path)
        .map_err(|e| NSError::Failed(format!("EVM private key derivation failed: {}", e)))?;
    let xpub = Xpub::from_priv(&secp, &child_prv);
    let public_key = xpub.public_key;
    let uncompressed = public_key.serialize_uncompressed();
    let compressed = public_key.serialize();

    // Ethereum address: Keccak-256 over the uncompressed public key without the 0x04 prefix,
    // then take the last 20 bytes and apply EIP-55 checksum casing.
    let hash = Keccak256::digest(&uncompressed[1..]);
    let mut addr20 = [0u8; 20];
    addr20.copy_from_slice(&hash[12..]);

    Ok(EvmMnemonicKey {
        derivation_path: path,
        private_key_hex: hex::encode(child_prv.private_key.secret_bytes()),
        public_key_uncompressed_hex: hex::encode(uncompressed),
        public_key_compressed_hex: hex::encode(compressed),
        address: to_eip55_address(&addr20),
    })
}

pub fn to_eip55_address(addr20: &[u8; 20]) -> String {
    let lower_hex = hex::encode(addr20);
    let hash = Keccak256::digest(lower_hex.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower_hex.chars().enumerate() {
        let nibble = (hash[i / 2] >> (4 * (1 - (i % 2)))) & 0x0f;
        if ch.is_ascii_hexdigit() && ch.is_ascii_lowercase() && nibble > 7 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

// Generate a random private key and return the PKCS#8 encoded bytes
pub fn generate_ed25519_key() -> (SigningKey, [u8; 48]) {
    let mut csprng = OsRng;
    let signing_key: SigningKey = SigningKey::generate(&mut csprng);
    let private_key_bytes = signing_key.to_bytes();
    let pkcs8_bytes = build_pkcs8(&private_key_bytes);

    (signing_key, pkcs8_bytes.try_into().unwrap())
}

// Encode the Ed25519 public key to a JWK
pub fn encode_ed25519_sk_to_pk_jwk(sk: &SigningKey) -> serde_json::Value {
    let public_key_jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": encode_ed25519_sk_to_pk(sk),
    });

    public_key_jwk
}

pub fn ed25519_to_decoding_key(sk: &[u8; 32]) -> NSResult<DecodingKey> {
    let public_key = DecodingKey::from_ed_der(sk);
    Ok(public_key)
}

pub fn jwk_to_ed25519_pk(jwk: &Jwk) -> NSResult<[u8; 32]> {
    let jwk_value =
        serde_json::to_value(jwk).map_err(|_| NSError::Failed("Invalid jwk".to_string()))?;
    if jwk_value.get("kty").and_then(|v| v.as_str()) != Some("OKP")
        || jwk_value.get("crv").and_then(|v| v.as_str()) != Some("Ed25519")
    {
        return Err(NSError::InvalidParam(
            "default authentication key must be an Ed25519 OKP JWK".to_string(),
        ));
    }
    let x = get_x_from_jwk(jwk)?;
    let x_bytes = URL_SAFE_NO_PAD
        .decode(x)
        .map_err(|_| NSError::Failed("jwk_to_ed25519_pk: Invalid x".to_string()))?;
    let x_bytes = x_bytes
        .try_into()
        .map_err(|_| NSError::Failed("jwk_to_ed25519_pk: Invalid x".to_string()))?;
    Ok(x_bytes)
}

pub fn encode_ed25519_sk_to_pk(sk: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes())
}

pub fn encode_ed25519_pkcs8_sk_to_pk(pkcs8_bytes: &[u8]) -> String {
    let sk_bytes = from_pkcs8(pkcs8_bytes).unwrap();
    let sk = SigningKey::from_bytes(&sk_bytes);

    encode_ed25519_sk_to_pk(&sk)
}

pub fn generate_ed25519_key_pair() -> (String, serde_json::Value) {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();

    let private_key_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(&pkcs8_bytes)
    );

    let public_key_jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);

    (private_key_pem, public_key_jwk)
}

pub fn generate_x25519_key_pair() -> (PublicKey, StaticSecret) {
    let mut csprng = OsRng;
    let signing_key: SigningKey = SigningKey::generate(&mut csprng);

    x25519_key_pair_from_ed25519(&signing_key)
}

fn x25519_key_pair_from_ed25519(signing_key: &SigningKey) -> (PublicKey, StaticSecret) {
    let x25519_public_key = PublicKey::from(signing_key.verifying_key().to_montgomery().to_bytes());
    let x25519_private_key = StaticSecret::from(clamp_integer(signing_key.to_scalar_bytes()));

    (x25519_public_key, x25519_private_key)
}

pub fn get_device_did_from_ed25519_jwk_str(jwk_public_key: &str) -> NSResult<String> {
    let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_str(jwk_public_key)
        .map_err(|_| NSError::Failed("Invalid public key".to_string()))?;
    let jwk_value =
        serde_json::to_value(jwk).map_err(|_| NSError::Failed("Invalid public key".to_string()))?;
    let x = jwk_value
        .get("x")
        .ok_or(NSError::Failed("Invalid public key".to_string()))?;
    let did = format!("did:dev:{}", x.as_str().unwrap());
    Ok(did)
}

pub fn get_device_did_from_ed25519_jwk(public_key: &serde_json::Value) -> NSResult<String> {
    let x = public_key
        .get("x")
        .ok_or(NSError::Failed("Invalid public key".to_string()))?;
    let did = format!("did:dev:{}", x.as_str().unwrap());
    Ok(did)
}

mod test {
    use crate::DID;

    use super::*;

    #[test]
    fn test_generate_buckyos_mnemonic_is_valid_twelve_words() {
        let mnemonic = generate_buckyos_mnemonic().unwrap();
        assert_eq!(mnemonic.split_whitespace().count(), 12);
        Mnemonic::parse_in_normalized(Language::English, &mnemonic).unwrap();
    }

    #[test]
    fn test_ed25519_to_x25519_matches_libsodium_vector() {
        let signing_key = SigningKey::from_bytes(&[1u8; 32]);
        let (public_key, private_key) = x25519_key_pair_from_ed25519(&signing_key);

        assert_eq!(
            hex::encode(private_key.to_bytes()),
            "58e86efb75fa4e2c410f46e16de9f6acae1a1703528651b69bc176c088bef36e"
        );
        assert_eq!(
            hex::encode(public_key.to_bytes()),
            "1b1b58dd50ea14b60da17b790cd02754d970c9bab864ebb3c0f3016fe51d3f57"
        );
        assert_eq!(
            PublicKey::from(&private_key).to_bytes(),
            public_key.to_bytes()
        );
    }

    #[test]
    fn test_generate_x25519_key_pair_share_secret() {
        let my_secret = EphemeralSecret::random();
        let my_public = PublicKey::from(&my_secret);

        //let (public_key1, private_key1) = generate_x25519_key_pair();
        let (public_key2, private_key2) = generate_x25519_key_pair();

        let share_secret1 = my_secret.diffie_hellman(&public_key2);
        let share_secret2 = private_key2.diffie_hellman(&my_public);

        assert_eq!(share_secret1.to_bytes(), share_secret2.to_bytes());
    }

    #[test]
    fn test_generate_ed25519_key_pair() {
        // 审计(krpc-s2s-payload-encryption-TODO §Phase1):测试不打印私钥材料
        let (private_key, public_key) = generate_ed25519_key_pair();
        assert!(private_key.contains("-----BEGIN PRIVATE KEY-----"));
        assert!(public_key.get("x").is_some());
        println!(
            "public_key: {}",
            serde_json::to_string(&public_key).unwrap()
        );
    }

    #[test]
    fn generate_ed25519_key_pair_to_local() {
        // Get temp path
        let temp_dir = std::env::temp_dir();
        let key_dir = temp_dir.join("buckyos").join("keys");
        if !key_dir.is_dir() {
            std::fs::create_dir_all(&key_dir).unwrap();
        }
        println!("key_dir: {:?}", key_dir);

        let (private_key, public_key) = generate_ed25519_key_pair();

        let sk_file = key_dir.join("private_key.pem");
        std::fs::write(&sk_file, private_key).unwrap();

        let pk_file = key_dir.join("public_key.json");
        std::fs::write(&pk_file, serde_json::to_string(&public_key).unwrap()).unwrap();
    }

    // #[test]
    fn test_load_pem_private_key() {
        // 审计(krpc-s2s-payload-encryption-TODO §Phase1):不打印私钥、
        // 转换后私钥或文件内容
        let key_path = Path::new("d:\\temp\\device_key.pem");
        let private_key = load_raw_private_key(&key_path).unwrap();
        let private_key_der = from_pkcs8(&private_key).unwrap();

        let private_key_x25519 =
            clamp_integer(SigningKey::from_bytes(&private_key_der).to_scalar_bytes());

        let file_content = std::fs::read_to_string("d:\\temp\\device_key.pem").unwrap();

        //let encoding_key = EncodingKey::from_ed_pem(file_content.as_bytes()).unwrap();
        let encoding_key = EncodingKey::from_ed_der(&private_key);
        let encoding_key2 = EncodingKey::from_ed_pem(file_content.as_bytes()).unwrap();
        let test_payload = json!({
            "sub": "1234567890",
            "name": "John Doe",
            "iat": 135790
        });
        let mut header = Header::new(Algorithm::EdDSA);

        let token = encode(&header, &test_payload, &encoding_key).unwrap();
        let token2 = encode(&header, &test_payload, &encoding_key2).unwrap();
        println!("token: {}", token);
        println!("token2: {}", token2);
        assert_eq!(token, token2);

        //let sn_public_key
        let did_str = "8vlobDX73HQj-w5TUjC_ynr_ljsWcDAgVOzsqXCw7no.dev.did";
        let sn_did = DID::from_str(did_str).unwrap();
        let sn_public_key = sn_did.get_ed25519_auth_key().unwrap();
        println!("sn_public_key: {:?}", sn_public_key);
        let sn_x25519_public_key = ed25519_dalek::VerifyingKey::from_bytes(&sn_public_key)
            .unwrap()
            .to_montgomery()
            .to_bytes();
        println!("sn_x_public_key: {:?}", sn_x25519_public_key);
        let sn_x_public_key = x25519_dalek::PublicKey::from(sn_x25519_public_key);

        let my_secret = EphemeralSecret::random();
        let my_public = PublicKey::from(&my_secret);
        let share_secret1 = my_secret.diffie_hellman(&sn_x_public_key);

        let sn_x25519_sk = x25519_dalek::StaticSecret::from(private_key_x25519);
        let share_secret2 = sn_x25519_sk.diffie_hellman(&my_public);
        assert_eq!(share_secret1.to_bytes(), share_secret2.to_bytes());
    }

    #[test]
    fn test_generate_ed25519_key_pair_from_mnemonic_print() {
        // Known BIP39 test mnemonic (English)
        let mnemonic = "crawl library carry despair master knee expose foot random bag icon asthma";
        let passphrase = Some("TREZOR");
        let index = 0u32;

        let (pem, jwk) = generate_ed25519_key_pair_from_mnemonic(mnemonic, passphrase, index)
            .expect("derive should succeed");

        // 审计:不打印派生私钥 PEM,只打印公钥 JWK
        println!(
            "mnemonic derived jwk: {}",
            serde_json::to_string(&jwk).unwrap()
        );

        // Basic sanity
        assert!(pem.contains("-----BEGIN PRIVATE KEY-----"));
        assert!(jwk.get("kty").unwrap() == "OKP");
        assert!(jwk.get("crv").unwrap() == "Ed25519");
        assert!(jwk.get("x").is_some());
    }

    #[test]
    fn test_mnemonic_derivation_vectors() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let vectors = [
            (
                0u32,
                "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIF4xu8hmb1YxptX7yh/UJuIXJ6yjmUdUkL8kwVfOTjzu\n-----END PRIVATE KEY-----\n",
                "TFCczaH036J93MRNk0bMMy5zpAha29uNOO7WgcWnrWo",
                "did:dev:TFCczaH036J93MRNk0bMMy5zpAha29uNOO7WgcWnrWo",
                "m/44'/60'/0'/0/0",
                "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727",
                "0237b0bb7a8288d38ed49a524b5dc98cff3eb5ca824c9f9dc0dfdb3d9cd600f299",
                "0437b0bb7a8288d38ed49a524b5dc98cff3eb5ca824c9f9dc0dfdb3d9cd600f299a6179912b7451c09896c4098eca7ce6b2e58330672795e847c4d6af44e024230",
                "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
            ),
            (
                1u32,
                "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJbxfiEsg4DzfDJyFvla6OaxgJkUhxw6CO7iOUdwB/11\n-----END PRIVATE KEY-----\n",
                "QTDEn2PegzU07spmHCZaX-3vaDdX22U8kgBkK_IMTuE",
                "did:dev:QTDEn2PegzU07spmHCZaX-3vaDdX22U8kgBkK_IMTuE",
                "m/44'/60'/0'/0/1",
                "9a983cb3d832fbde5ab49d692b7a8bf5b5d232479c99333d0fc8e1d21f1b55b6",
                "039fd0991d0222b4e1339c1a1a5b5f6d9f6a96672a3247b638ee6156d9ea877a2f",
                "049fd0991d0222b4e1339c1a1a5b5f6d9f6a96672a3247b638ee6156d9ea877a2f1735e3a9260940e4c2225c344a8cea6c7b6a6057d0eb90a9a875f446c131031d",
                "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0",
            ),
        ];

        for (
            index,
            expected_pem,
            expected_public_x,
            expected_did,
            expected_path,
            expected_private_key,
            expected_compressed_public_key,
            expected_uncompressed_public_key,
            expected_address,
        ) in vectors
        {
            let bucky = derive_bucky_key_from_mnemonic(mnemonic, None, index).unwrap();
            assert_eq!(bucky.private_key_pem, expected_pem);
            assert_eq!(
                bucky.public_jwk,
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": expected_public_x,
                })
            );
            assert_eq!(bucky.did, expected_did);

            let (legacy_pem, legacy_jwk) =
                generate_ed25519_key_pair_from_mnemonic(mnemonic, None, index).unwrap();
            assert_eq!(legacy_pem, bucky.private_key_pem);
            assert_eq!(legacy_jwk, bucky.public_jwk);

            let evm = derive_evm_key_from_mnemonic(mnemonic, None, index).unwrap();
            assert_eq!(evm.derivation_path, expected_path);
            assert_eq!(evm.private_key_hex, expected_private_key);
            assert_eq!(
                evm.public_key_compressed_hex,
                expected_compressed_public_key
            );
            assert_eq!(
                evm.public_key_uncompressed_hex,
                expected_uncompressed_public_key
            );
            assert_eq!(evm.address, expected_address);
        }
    }

    #[test]
    fn test_decode_jwt_claim_without_verify_rejects_invalid() {
        let err = decode_jwt_claim_without_verify("not-a-jwt").unwrap_err();
        assert!(matches!(err, NSError::Failed(_)));

        let err = decode_jwt_claim_without_verify("a.b").unwrap_err();
        assert!(matches!(err, NSError::Failed(_)));
    }

    #[test]
    fn test_from_pkcs8_rejects_invalid_data() {
        let too_short = vec![0u8; 10];
        let err = from_pkcs8(&too_short).unwrap_err();
        assert!(matches!(err, NSError::Failed(_)));

        let mut invalid_header = vec![0u8; 48];
        invalid_header[0] = 0x31; // wrong first byte
        let err = from_pkcs8(&invalid_header).unwrap_err();
        assert!(matches!(err, NSError::Failed(_)));
    }
}
