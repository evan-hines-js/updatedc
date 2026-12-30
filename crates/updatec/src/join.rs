//! Control-plane side of enrollment: the fleet CA that mints per-node client certificates. This
//! module is deliberately pure — no Kubernetes, no object store — so the security invariants can be
//! pinned by fast unit tests. The `gateway` `/enroll` handler wires it to the CRD API (agent
//! creation) and the repository (bundle).
//!
//! The property that matters most, tested below: the control plane certifies only the CSR's
//! **public key** and sets the certificate's subject and SAN itself, so a node that reaches `/enroll`
//! (authenticated by the shared fleet enrollment cert at the mTLS handshake) can never mint an
//! arbitrary identity — the leaf's `CN` is always the name the control plane assigned.

use std::io;

use updated_contracts::key::P256PublicKey;

use chrono::Datelike;
use rcgen::{
    CertificateSigningRequestParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SanType,
};
/// The SPIFFE trust domain the node identity is expressed under. Encoded as a URI SAN on every
/// minted leaf so a verified client cert names both the group it joined and its unique node.
const TRUST_DOMAIN: &str = "updated.fleet";

/// Default validity of a minted leaf certificate. Bounded so a leaked leaf is time-limited;
/// agents renew through the authenticated `/renew` endpoint during the final 30 days.
const LEAF_CERT_TTL_DAYS: i64 = 90;

/// The full identity a minted node leaf carries in its URI SAN: which repository the node enrolled
/// into, and which node it is. Both segments are authorization inputs — the fleet CA is shared
/// across every repository in a namespace, so a leaf minted for one repository is a perfectly valid
/// certificate on another repository's gateway and only the `repository` segment distinguishes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSpiffeId {
    repository: updated_contracts::identity::ResourceName,
    node: updated_contracts::identity::ResourceName,
}

impl NodeSpiffeId {
    /// Construct the one canonical repository-scoped node identity.
    ///
    /// Both components are Kubernetes resource identities before they cross certificate,
    /// object-key, status, and filesystem boundaries. Keeping the fields private and admitting
    /// them only through the shared DNS-subdomain grammar makes it impossible for minting,
    /// enrollment, telemetry, and parsing to disagree about which names are identities.
    pub fn new(repository: &str, node: &str) -> Option<Self> {
        let repository = updated_contracts::identity::ResourceName::new(repository).ok()?;
        let node = updated_contracts::identity::ResourceName::new(node).ok()?;
        Some(Self { repository, node })
    }

    pub fn repository(&self) -> &str {
        self.repository.as_str()
    }

    pub fn node(&self) -> &str {
        self.node.as_str()
    }

    /// The SAN URI this identity is encoded as. Minting and parsing share this one shape so the
    /// certificate a gateway issues and the identity another gateway reads back can never drift.
    pub fn uri(&self) -> String {
        format!(
            "spiffe://{TRUST_DOMAIN}/scope/{}/node/{}",
            self.repository, self.node
        )
    }

    /// Parse a URI SAN back into the identity it names, or `None` when it is not a node identity
    /// this control plane minted. Both segments must be present and non-empty: a URI that carries
    /// only the trust-domain prefix names no repository and no node, and must never be reduced to
    /// "some node, somewhere".
    pub fn parse(uri: &str) -> Option<Self> {
        let rest = uri.strip_prefix(&format!("spiffe://{TRUST_DOMAIN}/scope/"))?;
        let (repository, node) = rest.split_once("/node/")?;
        Self::new(repository, node)
    }
}

/// The node's public key (uncompressed EC point) from its PEM CSR — the value the control plane
/// pins on the `UpdateAgent` so it can later verify the node's *signed* telemetry against the same
/// key that certifies its mTLS leaf. This is the exact bytes `aws-lc-rs` `ECDSA_P256_SHA256`
/// verification (in `updated_contracts::telemetry::authenticate_report`) expects.
///
/// Extraction goes through the SAME parse the CA signs with, which verifies the CSR self-signature,
/// the signature algorithm, and the extension set. Proof-of-possession therefore holds at the
/// moment the key is read, not merely later at signing time: a caller that pins first and signs
/// afterwards would otherwise durably pin an attacker-chosen key onto a node name from a CSR whose
/// self-signature is garbage — the enrollment fails, but the pin (and the object) survives.
/// The key is admitted here, at the one place a pin is produced, through the one gate that admits
/// one — it is returned as a [`P256PublicKey`], so nothing downstream holds an unchecked pin.
/// CSR parsing accepts Ed25519, P-384 and RSA keys just as happily as P-256, and every one of them
/// would otherwise be pinned and certified — after which `authenticate_report` could
/// never verify a report the node sends. The node would then look permanently `Silent`: holding a
/// `maxUnavailable` slot in its group and a concurrency slot in its set, for a reason nothing
/// surfaces. Refusing the CSR turns that into a 400 at the moment of the mistake.
pub fn csr_public_key(csr_pem: &str) -> io::Result<P256PublicKey> {
    use rcgen::PublicKeyData;
    let csr = CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|error| io::Error::other(format!("parsing CSR: {error}")))?;
    P256PublicKey::from_point(csr.public_key.der_bytes()).map_err(|error| {
        io::Error::other(format!(
            "CSR public key {error}; nodes must enroll with an ECDSA P-256 key so their signed \
             telemetry can be verified"
        ))
    })
}

/// The fleet CA that signs per-node client certificates at `/enroll`. Loaded from the same
/// cert-manager CA the gateway trusts as its mTLS `client_ca`, so the leaves it mints are accepted
/// on the steady-state gateway.
pub struct IssuingCa {
    cert_pem: String,
    key: KeyPair,
}

impl IssuingCa {
    /// Load the CA from its PEM certificate and private key (the mounted `tls.crt` / `tls.key`).
    pub fn load(cert_pem: &str, key_pem: &str) -> io::Result<Self> {
        let key = KeyPair::from_pem(key_pem)
            .map_err(|error| io::Error::other(format!("loading issuing CA key: {error}")))?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("parsing issuing CA PEM: {error}"),
            )
        })?;
        let (remainder, parsed) =
            x509_parser::parse_x509_certificate(&pem.contents).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("parsing issuing CA DER: {error}"),
                )
            })?;
        let permitted_ca = parsed
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|constraints| constraints.value.ca);
        let permitted_signer = parsed
            .key_usage()
            .ok()
            .flatten()
            .is_some_and(|usage| usage.value.key_cert_sign());
        if !permitted_ca || !permitted_signer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "issuing certificate must be a CA permitted to sign certificates",
            ));
        }
        let certificate_key: &[u8] = parsed.public_key().subject_public_key.data.as_ref();
        if !remainder.is_empty() || certificate_key != key.der_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "issuing CA certificate and private key do not match",
            ));
        }
        Issuer::from_ca_cert_pem(cert_pem, &key)
            .map_err(|error| io::Error::other(format!("reconstructing issuing CA: {error}")))?;
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            key,
        })
    }

    /// Sign a node CSR into a client certificate. The CSR's subject and SAN are **discarded**: the
    /// control plane sets the subject to `CN=<name>` and a single URI SAN naming the enrollment
    /// `scope` (the repository) and node, and certifies only the CSR's public key (whose possession
    /// the CSR self-signature proves). Returns the leaf PEM.
    pub fn sign_client_csr(&self, scope: &str, name: &str, csr_pem: &str) -> io::Result<String> {
        // `from_pem` parses and verifies the CSR self-signature (proof the requester holds the
        // private key for the public key it presents).
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|error| io::Error::other(format!("parsing enrollment CSR: {error}")))?;
        // Overwrite everything identity-bearing; keep only `csr.public_key` (used by `signed_by`).
        csr.params.is_ca = IsCa::NoCa;
        csr.params.distinguished_name = rcgen::DistinguishedName::new();
        csr.params.distinguished_name.push(DnType::CommonName, name);
        let identity = NodeSpiffeId::new(scope, name).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "repository and node must use the canonical identity grammar",
            )
        })?;
        let uri = identity.uri();
        csr.params.subject_alt_names =
            vec![SanType::URI(uri.clone().try_into().map_err(|error| {
                io::Error::other(format!("encoding node URI SAN {uri}: {error}"))
            })?)];
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        // Bound the leaf's validity so a leaked leaf is not effectively permanent fleet-client-cert
        // access: it expires within LEAF_CERT_TTL_DAYS and access ends unless renewed. `not_before`
        // is backdated to the issuing day's midnight UTC to tolerate modest node clock skew. This
        // TTL is the single clear default; renewal re-signs the same pinned durable key.
        let issued = chrono::Utc::now().date_naive();
        let expires = issued + chrono::Duration::days(LEAF_CERT_TTL_DAYS);
        csr.params.not_before =
            rcgen::date_time_ymd(issued.year(), issued.month() as u8, issued.day() as u8);
        csr.params.not_after =
            rcgen::date_time_ymd(expires.year(), expires.month() as u8, expires.day() as u8);
        let issuer = Issuer::from_ca_cert_pem(&self.cert_pem, &self.key)
            .map_err(|error| io::Error::other(format!("reconstructing issuing CA: {error}")))?;
        let leaf = csr
            .signed_by(&issuer)
            .map_err(|error| io::Error::other(format!("signing join CSR: {error}")))?;
        Ok(leaf.pem())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
// These tests assert the end-to-end claim that a key pinned at enrollment is the key that later
// verifies that node's telemetry, which cannot be shown through the controller's report cache.
mod tests {
    use super::*;
    use rcgen::CertificateParams;

    /// A well-formed running digest for report fixtures. Nothing in this module reads it; a report
    /// simply needs one to be well formed.
    const DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    use rcgen::PublicKeyData;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, UnixTime};

    #[test]
    fn node_spiffe_ids_are_valid_by_construction() {
        let identity = NodeSpiffeId::new("production", "web-01").unwrap();
        assert_eq!(identity.repository(), "production");
        assert_eq!(identity.node(), "web-01");
        assert_eq!(NodeSpiffeId::parse(&identity.uri()), Some(identity));

        for (repository, node) in [
            ("Production", "web-01"),
            ("production", "web-01?admin=true"),
            ("production", "node_7"),
            ("production", "node-"),
            (&"r".repeat(64), "web-01"),
        ] {
            assert!(
                NodeSpiffeId::new(repository, node).is_none(),
                "admitted {repository:?}/{node:?}"
            );
        }
        assert!(
            NodeSpiffeId::new("con", "web-01").is_some(),
            "certificate identity must not add a filesystem-only reserved-name rule"
        );
        let maximum = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(
            maximum.len(),
            updated_contracts::identity::MAX_DNS_SUBDOMAIN_BYTES
        );
        assert!(
            NodeSpiffeId::new(&maximum, &maximum).is_some(),
            "every Kubernetes-valid repository and node identity must be representable"
        );
    }

    /// A CSR whose self-signature does not verify is refused, so no key is ever pinned without
    /// proof the requester holds it.
    ///
    /// Proof-of-possession is the reason `/enroll` can bind a node name to a key at all, and this
    /// crate gets it from `rcgen`'s parser rather than from code of its own — three doc comments
    /// say so, and nothing checked it. A dependency bump that stopped verifying, or a swap to a
    /// hand-rolled DER read, would have taken the property away silently and left the prose behind:
    /// an attacker who could reach `/enroll` would pin a public key they do not hold onto a node
    /// name, and that pin is what every later report is judged against.
    #[test]
    fn a_csr_whose_self_signature_is_broken_pins_nothing() {
        use base64::Engine as _;

        let key_pem = updated::csr::generate_key().unwrap();
        let csr_pem = updated::csr::csr_for(&key_pem, "updated enroll").unwrap();
        csr_public_key(&csr_pem).expect("the genuine CSR is admitted");

        // Flip a bit in the trailing signature. The last DER byte is inside the signature BIT
        // STRING, so every length in the structure stays valid and the CSR still parses — only the
        // signature stops verifying, which is exactly the case prose alone was covering.
        let body: String = csr_pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let mut der = base64::engine::general_purpose::STANDARD
            .decode(body.trim())
            .expect("a PEM CSR is base64");
        *der.last_mut().expect("a non-empty CSR") ^= 0x01;
        let reencoded = base64::engine::general_purpose::STANDARD.encode(&der);
        let forged = format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            reencoded
                .as_bytes()
                .chunks(64)
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );

        let error = csr_public_key(&forged)
            .expect_err("a CSR that proves nothing pins nothing")
            .to_string();
        // Specifically the signature check, not merely "the parse failed". `rcgen` maps a failed
        // `verify_signature` to its ring error, so this distinguishes the property under test from
        // a structurally broken CSR — which a byte flip in a length field would also produce, and
        // which would let this test keep passing for entirely the wrong reason. If a future `rcgen`
        // rewords this, confirm the new text still names a signature failure rather than relaxing
        // the assertion.
        assert!(
            error.contains("parsing CSR")
                && (error.contains("ring error") || error.contains("Invalid CSR signature")),
            "the refusal must come from verifying the self-signature, not from malformed DER: \
             {error}"
        );
    }

    #[test]
    fn pinned_csr_public_key_verifies_the_node_s_signed_telemetry() {
        // The full C trust chain across the crate boundary: a node generates a durable key and CSR;
        // the control plane pins the CSR's public key; the node signs a report with the SAME key;
        // the pinned key must verify it — and reject a tamper or a different key.
        let key_pem = updated::csr::generate_key().unwrap();
        let csr_pem = updated::csr::csr_for(&key_pem, "updated enroll").unwrap();
        let pinned = csr_public_key(&csr_pem).unwrap();

        let pkcs8_der = updated::csr::key_pem_to_pkcs8_der(&key_pem).unwrap();
        let mut report = updated_contracts::telemetry::NodeReport::new(
            "agent-9", "deploy-2", DIGEST, "2.0.0", DIGEST, DIGEST, true,
        )
        .unwrap();
        let envelope = crate::test_support::sign_report(&mut report, &pkcs8_der);
        let now_ms = updated_contracts::telemetry::now_ms();

        // The whole point of pinning the CSR's key at enrollment: it is the key that later verifies
        // this node's own signed telemetry, end to end.
        assert!(
            updated_contracts::telemetry::authenticate_report(&envelope, "agent-9", &pinned)
                .and_then(|report| report.fresh(now_ms))
                .is_some(),
            "pinned CSR key must verify the node's own signed report"
        );

        // Tampering with the signed payload after the fact breaks it.
        let mut tampered = envelope.clone();
        let mut inner: updated_contracts::telemetry::NodeReport = serde_json::from_slice(
            &base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &envelope.payload,
            )
            .unwrap(),
        )
        .unwrap();
        inner.healthy = false;
        tampered.payload = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&inner).unwrap(),
        );
        assert!(
            updated_contracts::telemetry::authenticate_report(&tampered, "agent-9", &pinned)
                .and_then(|report| report.fresh(now_ms))
                .is_none()
        );

        let other_key = updated::csr::generate_key().unwrap();
        let other_csr = updated::csr::csr_for(&other_key, "x").unwrap();
        let other_pin = csr_public_key(&other_csr).unwrap();
        assert!(
            updated_contracts::telemetry::authenticate_report(&envelope, "agent-9", &other_pin)
                .and_then(|report| report.fresh(now_ms))
                .is_none(),
            "a different node's pinned key must not verify this report"
        );
    }
    use rustls::server::WebPkiClientVerifier;
    use rustls::RootCertStore;
    use std::sync::Arc;
    use x509_parser::prelude::*;

    /// A throwaway fleet CA for tests, mirroring how cert-manager mints the real one.
    fn test_ca() -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "test fleet CA");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn issuing_ca_loads_only_a_matching_certificate_signing_pair() {
        let (cert, key) = test_ca();
        assert!(IssuingCa::load(&cert, &key).is_ok());

        let (_, other_key) = test_ca();
        let error = IssuingCa::load(&cert, &other_key).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&leaf_key)
            .unwrap();
        let error = IssuingCa::load(&leaf.pem(), &leaf_key.serialize_pem())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    fn parse_leaf(leaf_pem: &str) -> Vec<u8> {
        CertificateDer::from_pem_slice(leaf_pem.as_bytes())
            .unwrap()
            .to_vec()
    }

    #[test]
    fn certificate_signing_refuses_an_invalid_spiffe_identity() {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        let csr =
            updated::csr::csr_for(&updated::csr::generate_key().unwrap(), "identity").unwrap();

        for (repository, node) in [
            ("Production", "agent-7"),
            ("production", "agent-7?admin=true"),
        ] {
            let error = ca.sign_client_csr(repository, node, &csr).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn certificate_signing_accepts_maximum_kubernetes_identities() {
        let maximum = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        let csr =
            updated::csr::csr_for(&updated::csr::generate_key().unwrap(), "identity").unwrap();

        let leaf = ca.sign_client_csr(&maximum, &maximum, &csr).unwrap();
        let leaf_der = parse_leaf(&leaf);
        let (_, certificate) = X509Certificate::from_der(&leaf_der).unwrap();
        let san = certificate
            .subject_alternative_name()
            .unwrap()
            .expect("leaf must carry a SAN");
        let expected_uri = NodeSpiffeId::new(&maximum, &maximum).unwrap().uri();
        assert!(san
            .value
            .general_names
            .iter()
            .any(|name| { matches!(name, GeneralName::URI(uri) if *uri == expected_uri) }));
    }

    #[test]
    fn signs_a_csr_the_steady_state_gateway_accepts() {
        updated::tls::install_crypto_provider();
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        let csr = updated::csr::csr_for(
            &updated::csr::generate_key().unwrap(),
            "updated enroll canary",
        )
        .unwrap();
        let leaf = ca.sign_client_csr("canary", "agent-7", &csr).unwrap();

        // The minted leaf must verify against the fleet CA exactly as the gateway's mTLS client
        // verifier (built from the same CA) will admit it.
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca_cert_pem.as_bytes()).unwrap())
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(updated::tls::crypto_provider()),
        )
        .build()
        .unwrap();
        let leaf_der = CertificateDer::from(parse_leaf(&leaf));
        verifier
            .verify_client_cert(&leaf_der, &[], UnixTime::now())
            .expect("gateway must accept a leaf signed by the fleet CA");
    }

    #[test]
    fn minted_leaf_has_a_bounded_validity_window() {
        // A leaked token or leaf must not be permanent: the leaf expires within ~LEAF_CERT_TTL_DAYS,
        // not in the year 2100. Guards against regressing back to a fixed wide window.
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        let csr =
            updated::csr::csr_for(&updated::csr::generate_key().unwrap(), "ttl canary").unwrap();
        let leaf = ca.sign_client_csr("canary", "agent-3", &csr).unwrap();
        let der = parse_leaf(&leaf);
        let (_, cert) = X509Certificate::from_der(&der).unwrap();
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let span_days = (not_after - not_before) / 86_400;
        assert_eq!(
            span_days, LEAF_CERT_TTL_DAYS,
            "leaf TTL must be the bounded default"
        );
        // And it is anchored near now, not decades away.
        let now = chrono::Utc::now().timestamp();
        assert!(
            (now - not_before) < 2 * 86_400
                && (not_after - now) < (LEAF_CERT_TTL_DAYS + 1) * 86_400,
            "leaf validity must be anchored at issuance, not a fixed 2020..2100 window"
        );
    }

    #[test]
    fn certifies_the_csr_key_but_sets_identity_itself() {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        // A hostile CSR that asks to be someone else entirely.
        let csr = updated::csr::csr_for(&updated::csr::generate_key().unwrap(), "CN=admin,O=evil")
            .unwrap();
        let name = "agent-9";
        let leaf = ca.sign_client_csr("canary", name, &csr).unwrap();

        let der = parse_leaf(&leaf);
        let (_, cert) = X509Certificate::from_der(&der).unwrap();

        // Subject is what the control plane chose, not what the CSR asked for.
        let cn: &str = cert
            .subject()
            .iter_common_name()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        assert_eq!(cn, name);
        assert!(!leaf.is_empty());

        // The SAN names the joined group and the node — the identity the CP assigned.
        let san = cert
            .subject_alternative_name()
            .unwrap()
            .expect("leaf must carry a SAN");
        let uris: Vec<String> = san
            .value
            .general_names
            .iter()
            .filter_map(|gn| match gn {
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(
            uris,
            vec![format!("spiffe://{TRUST_DOMAIN}/scope/canary/node/{name}")]
        );

        // The certified public key is the CSR's public key (proof-of-possession), not a key the CP
        // substituted: it matches the SubjectPublicKeyInfo the CSR carried.
        // `der_bytes()` is the raw public key (the EC point); x509-parser's `subject_public_key`
        // bit string holds exactly that, inside the leaf's SubjectPublicKeyInfo.
        let csr_params = CertificateSigningRequestParams::from_pem(&csr).unwrap();
        assert_eq!(
            &*cert.public_key().subject_public_key.data,
            csr_params.public_key.der_bytes(),
            "the leaf must certify the CSR's own public key"
        );
    }

    /// A CSR is not automatically an ECDSA P-256 CSR: rcgen parses Ed25519, P-384 and RSA just as
    /// happily. Pinning one of those keys mints a leaf for a node whose every signed report is then
    /// rejected by `authenticate_report`, leaving it permanently `Silent` — spending its
    /// group's `maxUnavailable` and its set's concurrency slot with nothing to explain it. The wrong
    /// key type must fail at enrollment instead.
    #[test]
    fn a_csr_whose_key_is_not_a_p256_point_is_refused() {
        for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ECDSA_P384_SHA384] {
            let key = KeyPair::generate_for(algorithm).unwrap();
            let mut params = CertificateParams::new(vec![]).unwrap();
            params
                .distinguished_name
                .push(DnType::CommonName, "updated enroll");
            let csr = params.serialize_request(&key).unwrap().pem().unwrap();
            // The CSR itself is well formed — it parses, and the CA would sign it.
            assert!(CertificateSigningRequestParams::from_pem(&csr).is_ok());
            assert!(
                csr_public_key(&csr).is_err(),
                "a {algorithm:?} CSR must never produce a pinned key"
            );
        }
        // The one accepted shape still is.
        let key_pem = updated::csr::generate_key().unwrap();
        let csr = updated::csr::csr_for(&key_pem, "updated enroll").unwrap();
        assert_eq!(csr_public_key(&csr).unwrap().as_bytes().len(), 65);
    }

    /// A tiny deterministic xorshift PRNG. Seeded from a constant so a fuzz failure reproduces
    /// exactly in CI (no wall-clock, no `rand`).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| (self.next() & 0xff) as u8).collect()
        }
        fn ascii(&mut self, n: usize) -> String {
            (0..n)
                .map(|_| (b'a' + (self.next() % 26) as u8) as char)
                .collect()
        }
    }

    #[test]
    fn fuzz_signing_is_robust_and_identity_is_always_control_plane_set() {
        updated::tls::install_crypto_provider();
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca_cert_pem.as_bytes()).unwrap())
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(updated::tls::crypto_provider()),
        )
        .build()
        .unwrap();
        let mut rng = Rng(0x9e3779b97f4a7c15);

        // Arbitrary, non-CSR input must be rejected — never a panic, never a signed certificate.
        for _ in 0..512 {
            let len = 1 + (rng.next() % 96) as usize;
            let garbage = String::from_utf8_lossy(&rng.bytes(len)).into_owned();
            assert!(
                ca.sign_client_csr("g", "agent-x", &garbage).is_err(),
                "arbitrary bytes must never yield a certificate"
            );
        }

        // For any *valid* CSR — whatever hostile subject it carries, whatever scope/name — the
        // minted leaf always verifies against the fleet CA and always bears the control-plane name.
        for i in 0..48 {
            let (subject_len, scope_len) = (
                1 + (rng.next() % 40) as usize,
                1 + (rng.next() % 20) as usize,
            );
            let subject = rng.ascii(subject_len);
            let scope = rng.ascii(scope_len);
            let name = format!("agent-{i}");
            let csr =
                updated::csr::csr_for(&updated::csr::generate_key().unwrap(), &subject).unwrap();
            let leaf = ca.sign_client_csr(&scope, &name, &csr).unwrap();
            let leaf_der = CertificateDer::from(parse_leaf(&leaf));
            verifier
                .verify_client_cert(&leaf_der, &[], UnixTime::now())
                .expect("every minted leaf must be accepted by the gateway CA");
            let (_, cert) = X509Certificate::from_der(&leaf_der).unwrap();
            let cn: &str = cert
                .subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap();
            assert_eq!(
                cn, name,
                "subject is always the CP-assigned name, never the CSR's"
            );
        }
    }

    #[test]
    fn distinct_names_one_scope_yield_distinct_identities() {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca = IssuingCa::load(&ca_cert_pem, &ca_key_pem).unwrap();
        let (name_a, name_b) = ("agent-a", "agent-b");
        let csr_a = updated::csr::csr_for(&updated::csr::generate_key().unwrap(), "a").unwrap();
        let csr_b = updated::csr::csr_for(&updated::csr::generate_key().unwrap(), "b").unwrap();
        let leaf_a = ca.sign_client_csr("canary", name_a, &csr_a).unwrap();
        let leaf_b = ca.sign_client_csr("canary", name_b, &csr_b).unwrap();
        assert_ne!(name_a, name_b);
        assert_ne!(leaf_a, leaf_b, "each node gets its own certificate");
    }
}
