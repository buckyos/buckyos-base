use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use serde_json::json;

fn roots(tmp: &tempfile::TempDir) -> IdentityRoots {
    IdentityRoots::new(
        tmp.path().join("local").join("identity"),
        tmp.path().join("security"),
    )
}

fn test_did_document(did: &DID, seed: [u8; 32]) -> Value {
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://buckyos.ai/ns/did/v1"],
        "id": did.to_string(),
        "verificationMethod": [{
            "id": "#main_key",
            "type": "JsonWebKey2020",
            "controller": did.to_string(),
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(public)
            }
        }],
        "authentication": ["#main_key"],
        "service": [{
            "id": "#did-object",
            "type": "DIDObjectService",
            "serviceEndpoint": "https://service.example.com/",
            "profile": "https://service.example.com/profile.json"
        }]
    })
}

fn test_pkcs8_pem(seed: [u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        0x04, 0x20,
    ];
    der.extend_from_slice(&seed);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}

fn write_default_identity(roots: &IdentityRoots, did: &DID, seed: [u8; 32]) {
    let public_dir = roots.public_dir(&did.to_string()).unwrap();
    let security_dir = roots.security_dir(&did.to_string()).unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    fs::create_dir_all(&security_dir).unwrap();
    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&test_did_document(did, seed)).unwrap(),
    )
    .unwrap();
    fs::write(
        security_dir.join("authentication.private.pem"),
        test_pkcs8_pem(seed),
    )
    .unwrap();
}

#[test]
fn path_helper_maps_did_and_hostname_to_stable_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);

    assert_eq!(
        roots.raw_host_uri("did:web:node1.example.com").unwrap(),
        "node1.example.com"
    );
    assert_eq!(
        roots.dir_name("did:web:node1.example.com").unwrap(),
        "node1.example.com"
    );
    assert_eq!(
        roots
            .public_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::Fullchain,
            )
            .unwrap(),
        tmp.path()
            .join("local/identity/node1.example.com/server.fullchain.pem")
    );
    assert_eq!(
        roots
            .security_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::PrivateKey,
            )
            .unwrap(),
        tmp.path()
            .join("security/node1.example.com/server.private.pem")
    );
}

#[test]
fn did_document_material_uses_well_known_style_doc_type_files() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);

    assert_eq!(
        roots
            .public_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::DidDocJson(None),
            )
            .unwrap(),
        tmp.path().join("local/identity/node1.example.com/did.json")
    );
    assert_eq!(
        roots
            .public_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::DidDocJwt(None),
            )
            .unwrap(),
        tmp.path()
            .join("local/identity/node1.example.com/did_doc.jwt")
    );
    assert_eq!(
        roots
            .public_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::DidDocJson(Some(DidDocType::Zone)),
            )
            .unwrap(),
        tmp.path()
            .join("local/identity/node1.example.com/zone.json")
    );
    assert_eq!(
        roots
            .public_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::DidDocJson(Some(DidDocType::Owner)),
            )
            .unwrap(),
        tmp.path()
            .join("local/identity/node1.example.com/owner.json")
    );
    assert_eq!(
        roots
            .public_file(
                "node1.example.com",
                IdentityUsage::Server,
                IdentityMaterial::DidDocJwt(Some(DidDocType::custom("profile"))),
            )
            .unwrap(),
        tmp.path()
            .join("local/identity/node1.example.com/profile.jwt")
    );
}

#[test]
fn did_document_material_rejects_unsafe_doc_type_file_stems() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);

    assert!(matches!(
        roots.public_file(
            "node1.example.com",
            IdentityUsage::Server,
            IdentityMaterial::DidDocJson(Some(DidDocType::custom("../owner"))),
        ),
        Err(NSError::InvalidParam(_))
    ));
    assert!(matches!(
        roots.public_file(
            "node1.example.com",
            IdentityUsage::Server,
            IdentityMaterial::DidDocJwt(Some(DidDocType::custom("profile/v1"))),
        ),
        Err(NSError::InvalidParam(_))
    ));
}

#[test]
fn path_did_uses_encoded_raw_host_uri() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);

    assert_eq!(
        roots
            .raw_host_uri("did:web:example.com:user:alice")
            .unwrap(),
        "example.com/user/alice"
    );
    assert_eq!(
        roots.dir_name("did:web:example.com:user:alice").unwrap(),
        "example.com%2Fuser%2Falice"
    );
    assert_eq!(
        roots.public_dir("did:web:example.com:user:alice").unwrap(),
        tmp.path().join("local/identity/example.com%2Fuser%2Falice")
    );
    assert_eq!(
        decode_filename("example.com%2Fuser%2Falice").unwrap(),
        "example.com/user/alice"
    );
    assert_eq!(
        encode_filename("example.com%2Fuser"),
        "example.com%252Fuser"
    );
}

#[test]
fn hostname_input_uses_raw_hostname_without_did_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);

    assert_eq!(
        roots.raw_host_uri("example.com:3000").unwrap(),
        "example.com:3000"
    );
    assert_eq!(
        roots.dir_name("example.com:3000").unwrap(),
        "example.com%3A3000"
    );

    let public_dir = roots.public_dir("example.com:3000").unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    let matched = roots
        .find_identity_material_dir("example.com:3000")
        .unwrap();
    assert_eq!(matched.match_type, IdentityMatchType::Exact);
    assert_eq!(matched.raw_host_uri, "example.com:3000");
    assert_eq!(matched.dir_name, "example.com%3A3000");
    assert_eq!(matched.public_dir, public_dir);
}

#[test]
fn wildcard_lookup_checks_exact_first_then_single_label_wildcard() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let wildcard_dir = roots.public_dir("*.example.com").unwrap();
    fs::create_dir_all(&wildcard_dir).unwrap();
    fs::write(wildcard_dir.join("server.fullchain.pem"), "not a cert").unwrap();

    let matched = roots
        .find_public_file(
            "api.example.com",
            IdentityUsage::Server,
            IdentityMaterial::Fullchain,
        )
        .unwrap();
    assert_eq!(matched.match_type, IdentityMatchType::Wildcard);
    assert_eq!(matched.raw_host_uri, "_.example.com");

    assert!(roots
        .find_public_file(
            "example.com",
            IdentityUsage::Server,
            IdentityMaterial::Fullchain,
        )
        .is_err());
    assert!(roots
        .find_public_file(
            "a.b.example.com",
            IdentityUsage::Server,
            IdentityMaterial::Fullchain,
        )
        .is_err());

    let exact_dir = roots.public_dir("api.example.com").unwrap();
    fs::create_dir_all(&exact_dir).unwrap();
    fs::write(exact_dir.join("server.fullchain.pem"), "exact").unwrap();
    let matched = roots
        .find_public_file(
            "api.example.com",
            IdentityUsage::Server,
            IdentityMaterial::Fullchain,
        )
        .unwrap();
    assert_eq!(matched.match_type, IdentityMatchType::Exact);
}

#[test]
fn did_web_helpers_follow_method_mapping() {
    assert_eq!(
        did_web_document_url("did:web:example.com").unwrap(),
        "https://example.com/.well-known/did.json"
    );
    assert_eq!(
        did_web_document_url("did:web:example.com:user:alice").unwrap(),
        "https://example.com/user/alice/did.json"
    );
    assert_eq!(
        did_web_dns_san("did:web:example.com:user:alice").unwrap(),
        "example.com"
    );
    assert_eq!(did_web_dns_san("*.example.com").unwrap(), "*.example.com");
    assert!(did_web_dns_san("did:bns:waterflier").is_err());
}

#[test]
fn load_keyref_supports_file_signer_and_remote_meta() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let keyref_dir = roots.security_dir("node1.example.com").unwrap();
    fs::create_dir_all(&keyref_dir).unwrap();
    let keyref_path = keyref_dir.join("server.keyref.json");

    fs::write(
        &keyref_path,
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": "did:web:node1.example.com",
            "usage": "server",
            "algorithm": "P-256",
            "public_key_fingerprint": "sha256:test",
            "mode": "file",
            "exportable": true,
            "ref": {
                "type": "file",
                "path": "${BUCKYOS_SECURITY_ROOT}/node1.example.com/server.private.pem",
                "format": "pkcs8-pem"
            }
        })
        .to_string(),
    )
    .unwrap();
    let keyref = roots.load_keyref(&keyref_path).unwrap();
    assert_eq!(keyref.usage, IdentityUsage::Server);
    assert!(matches!(keyref.access, KeyAccess::File { .. }));
    assert_eq!(
        roots
            .private_key_file_for_legacy_tool("node1.example.com", IdentityUsage::Server)
            .unwrap(),
        keyref_dir.join("server.private.pem")
    );

    fs::write(
        &keyref_path,
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": "did:web:node1.example.com",
            "usage": "server",
            "algorithm": "P-256",
            "public_key_fingerprint": "sha256:test",
            "mode": "signer",
            "exportable": false,
            "ref": {
                "type": "unix-socket",
                "endpoint": "${BUCKYOS_ROOT}/run/identity/server.sock",
                "protocol": "buckyos-sign-v1"
            }
        })
        .to_string(),
    )
    .unwrap();
    let keyref = roots.load_keyref(&keyref_path).unwrap();
    assert!(matches!(keyref.access, KeyAccess::Signer { .. }));
    assert!(matches!(
        roots.private_key_file_for_legacy_tool("node1.example.com", IdentityUsage::Server),
        Err(NSError::Failed(message)) if message == "PrivateKeyNotExportable"
    ));

    fs::write(
        &keyref_path,
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": "did:web:node1.example.com",
            "usage": "server",
            "algorithm": "P-256",
            "public_key_fingerprint": "sha256:test",
            "mode": "remote-meta",
            "exportable": false,
            "ref": {
                "type": "meta",
                "url": "https://keys.example.com/node1/server.meta.json",
                "method": "buckyos-remote-sign-v1"
            }
        })
        .to_string(),
    )
    .unwrap();
    let keyref = roots.load_keyref(&keyref_path).unwrap();
    assert!(matches!(keyref.access, KeyAccess::RemoteMeta { .. }));
}

#[test]
fn parse_metadata_and_local_status_uses_flat_files() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let public_dir = roots.public_dir("node1.example.com").unwrap();
    let security_dir = roots.security_dir("node1.example.com").unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    fs::create_dir_all(&security_dir).unwrap();

    fs::write(
        public_dir.join("server.fullchain.pem"),
        "-----BEGIN CERTIFICATE-----\nY2VydA==\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    fs::write(
        security_dir.join("server.keyref.json"),
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": "did:web:node1.example.com",
            "usage": "server",
            "algorithm": "P-256",
            "public_key_fingerprint": "sha256:test",
            "mode": "file",
            "exportable": true,
            "ref": {
                "type": "file",
                "path": "server.private.pem",
                "format": "pkcs8-pem"
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        public_dir.join("server.meta.json"),
        json!({
            "schema": X509_METADATA_SCHEMA,
            "did": "did:web:node1.example.com",
            "raw_host_uri": "node1.example.com",
            "dir_name": "node1.example.com",
            "usage": "server",
            "match": { "type": "exact", "host": "node1.example.com" },
            "certificate": {
                "not_before": "1970-01-01T00:00:00Z",
                "not_after": "2999-01-01T00:00:00Z",
                "public_key_fingerprint": "sha256:test"
            },
            "san": { "dns": ["node1.example.com"], "uri": ["did:web:node1.example.com"] }
        })
        .to_string(),
    )
    .unwrap();

    let metadata = roots
        .parse_x509_metadata("node1.example.com", IdentityUsage::Server)
        .unwrap();
    assert_eq!(metadata.dir_name, "node1.example.com");

    let status = roots
        .check_x509_local_status("node1.example.com", IdentityUsage::Server)
        .unwrap();
    assert!(status.material_present);
    assert!(status.locally_usable);
    assert_eq!(status.match_type.as_deref(), Some("exact"));
    assert!(!status.expired);
    assert_eq!(status.key_matches_certificate, Some(true));
    assert_eq!(status.did_binding_valid, Some(true));
}

#[test]
fn local_status_directly_binds_private_key_to_certificate_without_keyref() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let public_dir = roots.public_dir("node1.example.com").unwrap();
    let security_dir = roots.security_dir("node1.example.com").unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    fs::create_dir_all(&security_dir).unwrap();

    let matching =
        rcgen::generate_simple_self_signed(vec!["node1.example.com".to_string()]).unwrap();
    fs::write(public_dir.join("server.cert.pem"), matching.cert.pem()).unwrap();
    fs::write(
        security_dir.join("server.private.pem"),
        matching.signing_key.serialize_pem(),
    )
    .unwrap();
    fs::write(
        public_dir.join("server.meta.json"),
        json!({
            "schema": X509_METADATA_SCHEMA,
            "did": "did:web:node1.example.com",
            "raw_host_uri": "node1.example.com",
            "dir_name": "node1.example.com",
            "usage": "server",
            "match": { "type": "exact", "host": "node1.example.com" },
            "certificate": {
                "not_before": "1970-01-01T00:00:00Z",
                "not_after": "2999-01-01T00:00:00Z"
            },
            "san": { "dns": ["node1.example.com"], "uri": ["did:web:node1.example.com"] }
        })
        .to_string(),
    )
    .unwrap();

    let status = roots
        .check_x509_local_status("node1.example.com", IdentityUsage::Server)
        .unwrap();
    assert!(status.locally_usable);
    assert_eq!(status.key_matches_certificate, Some(true));
    assert!(!security_dir.join("server.keyref.json").exists());

    let mismatched =
        rcgen::generate_simple_self_signed(vec!["node1.example.com".to_string()]).unwrap();
    fs::write(
        security_dir.join("server.private.pem"),
        mismatched.signing_key.serialize_pem(),
    )
    .unwrap();
    let status = roots
        .check_x509_local_status("node1.example.com", IdentityUsage::Server)
        .unwrap();
    assert!(!status.locally_usable);
    assert_eq!(status.key_matches_certificate, Some(false));
}

#[test]
fn standard_did_identity_loads_direct_file_without_keyref() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let did = DID::new("bns", "event-service.alice");
    write_default_identity(&roots, &did, [3u8; 32]);
    let public_dir = roots.public_dir(&did.to_string()).unwrap();
    fs::write(public_dir.join("app.json"), "{}").unwrap();
    fs::write(public_dir.join("info.json"), "{}").unwrap();

    let loaded = roots.load_local_default_ed25519_identity(&did).unwrap();
    assert_eq!(loaded.did(), &did);
    assert_eq!(
        loaded.public_key(),
        SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .to_bytes()
    );
    assert!(!roots
        .security_dir(&did.to_string())
        .unwrap()
        .join("authentication.keyref.json")
        .exists());
}

#[test]
fn direct_private_file_wins_over_keyref_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let did = DID::new("web", "event-service.example.com");
    write_default_identity(&roots, &did, [3u8; 32]);
    let security_dir = roots.security_dir(&did.to_string()).unwrap();
    fs::write(
        security_dir.join("authentication.keyref.json"),
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": did.to_string(),
            "usage": "authentication",
            "algorithm": "Ed25519",
            "public_key_fingerprint": "sha256:ignored",
            "mode": "signer",
            "exportable": false,
            "ref": {
                "type": "unix-socket",
                "endpoint": "/tmp/ignored.sock",
                "protocol": "sign-only"
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(matches!(
        roots.resolve_private_key_access(&did).unwrap(),
        KeyAccess::File { path, .. }
            if path == security_dir.join("authentication.private.pem")
    ));
    assert!(roots.load_local_default_ed25519_identity(&did).is_ok());
}

#[test]
fn file_keyref_is_used_only_when_direct_file_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let did = DID::new("web", "event-service.example.com");
    let public_dir = roots.public_dir(&did.to_string()).unwrap();
    let security_dir = roots.security_dir(&did.to_string()).unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    fs::create_dir_all(&security_dir).unwrap();
    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&test_did_document(&did, [5u8; 32])).unwrap(),
    )
    .unwrap();
    let alternate = security_dir.join("hsm-export.private.pem");
    fs::write(&alternate, test_pkcs8_pem([5u8; 32])).unwrap();
    fs::write(
        security_dir.join("authentication.keyref.json"),
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": did.to_string(),
            "usage": "authentication",
            "algorithm": "Ed25519",
            "public_key_fingerprint": "sha256:not-used-for-default-binding",
            "mode": "file",
            "exportable": true,
            "ref": {
                "type": "file",
                "path": alternate.to_string_lossy(),
                "format": "pkcs8-pem"
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        roots
            .load_local_default_ed25519_identity(&did)
            .unwrap()
            .public_key(),
        SigningKey::from_bytes(&[5u8; 32])
            .verifying_key()
            .to_bytes()
    );
}

#[test]
fn default_identity_binding_failures_are_explicit() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let did = DID::new("web", "event-service.example.com");
    write_default_identity(&roots, &did, [3u8; 32]);

    let public_dir = roots.public_dir(&did.to_string()).unwrap();
    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&test_did_document(
            &DID::new("web", "other.example.com"),
            [3u8; 32],
        ))
        .unwrap(),
    )
    .unwrap();
    assert!(roots
        .load_local_default_ed25519_identity(&did)
        .unwrap_err()
        .to_string()
        .contains("does not match requested"));

    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&test_did_document(&did, [7u8; 32])).unwrap(),
    )
    .unwrap();
    assert!(roots
        .load_local_default_ed25519_identity(&did)
        .unwrap_err()
        .to_string()
        .contains("does not match"));

    let mut non_ed = test_did_document(&did, [3u8; 32]);
    non_ed["verificationMethod"][0]["publicKeyJwk"]["crv"] = json!("X25519");
    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&non_ed).unwrap(),
    )
    .unwrap();
    assert!(roots
        .load_local_default_ed25519_public_key(&did)
        .unwrap_err()
        .to_string()
        .contains("Ed25519"));
}

#[test]
fn authentication_material_never_uses_wildcard_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let requested = DID::new("web", "api.example.com");
    let wildcard = DID::new("web", "_.example.com");
    write_default_identity(&roots, &wildcard, [3u8; 32]);
    assert!(roots
        .did_document_file(&requested)
        .unwrap()
        .ends_with("api.example.com/did.json"));
    assert!(roots
        .find_public_file(
            &requested.to_string(),
            IdentityUsage::Authentication,
            IdentityMaterial::DidDocJson(None),
        )
        .is_err());
    assert!(roots
        .resolve_private_key_access(&requested)
        .unwrap_err()
        .to_string()
        .contains("authentication private key"));
}

#[test]
fn sign_only_authentication_keyref_cannot_supply_key_agreement() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let did = DID::new("web", "event-service.example.com");
    let public_dir = roots.public_dir(&did.to_string()).unwrap();
    let security_dir = roots.security_dir(&did.to_string()).unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    fs::create_dir_all(&security_dir).unwrap();
    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&test_did_document(&did, [3u8; 32])).unwrap(),
    )
    .unwrap();
    fs::write(
        security_dir.join("authentication.keyref.json"),
        json!({
            "schema": IDENTITY_KEYREF_SCHEMA,
            "kind": "key",
            "did": did.to_string(),
            "usage": "authentication",
            "algorithm": "Ed25519",
            "public_key_fingerprint": "sha256:test",
            "mode": "signer",
            "exportable": false,
            "ref": {
                "type": "unix-socket",
                "endpoint": "/tmp/signer.sock",
                "protocol": "sign-only"
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(roots
        .load_local_default_ed25519_identity(&did)
        .unwrap_err()
        .to_string()
        .contains("KeyAgreementNotSupported"));
}

#[test]
fn public_only_material_is_not_a_usable_local_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let did = DID::new("web", "peer-only.example.com");
    let public_dir = roots.public_dir(&did.to_string()).unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&test_did_document(&did, [8u8; 32])).unwrap(),
    )
    .unwrap();

    assert!(roots.find_identity_material_dir(&did.to_string()).is_ok());
    assert!(roots
        .load_local_default_ed25519_identity(&did)
        .unwrap_err()
        .to_string()
        .contains("authentication private key"));
}

#[test]
fn keyref_without_the_current_schema_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let keyref_dir = roots.security_dir("node1.example.com").unwrap();
    fs::create_dir_all(&keyref_dir).unwrap();
    let keyref_path = keyref_dir.join("server.keyref.json");
    let mut keyref = json!({
        "kind": "key",
        "did": "did:web:node1.example.com",
        "usage": "server",
        "algorithm": "P-256",
        "public_key_fingerprint": "sha256:test",
        "mode": "file",
        "exportable": true,
        "ref": { "type": "file", "path": "server.private.pem" }
    });

    for (schema, found) in [
        (None, "found none"),
        (Some("buckyos.identity.keyref.v0"), "found buckyos.identity.keyref.v0"),
    ] {
        if let Some(schema) = schema {
            keyref["schema"] = json!(schema);
        }
        fs::write(&keyref_path, keyref.to_string()).unwrap();
        let err = roots.load_keyref(&keyref_path).unwrap_err().to_string();
        assert!(err.contains("unsupported keyref schema"), "{err}");
        assert!(err.contains(found), "{err}");
    }
}

#[test]
fn x509_metadata_without_the_current_schema_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let roots = roots(&tmp);
    let public_dir = roots.public_dir("node1.example.com").unwrap();
    fs::create_dir_all(&public_dir).unwrap();
    let mut metadata = json!({
        "did": "did:web:node1.example.com",
        "raw_host_uri": "node1.example.com",
        "dir_name": "node1.example.com",
        "usage": "server"
    });

    for (schema, found) in [
        (None, "found none"),
        (
            Some("buckyos.identity.x509.metadata.v0"),
            "found buckyos.identity.x509.metadata.v0",
        ),
    ] {
        if let Some(schema) = schema {
            metadata["schema"] = json!(schema);
        }
        fs::write(public_dir.join("server.meta.json"), metadata.to_string()).unwrap();
        let err = roots
            .parse_x509_metadata("node1.example.com", IdentityUsage::Server)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported x509 metadata schema"), "{err}");
        assert!(err.contains(found), "{err}");
        let status = roots
            .check_x509_local_status("node1.example.com", IdentityUsage::Server)
            .unwrap();
        assert!(!status.locally_usable);
    }
}
