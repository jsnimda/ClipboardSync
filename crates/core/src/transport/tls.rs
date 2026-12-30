use crate::Identity;
use ed25519::pkcs8::{EncodePrivateKey, KeypairBytes, PublicKeyBytes};
use rustls::{
    crypto::ring::sign::any_eddsa_type, pki_types::PrivatePkcs8KeyDer, sign::CertifiedKey,
};
use std::sync::Arc;

pub(super) fn raw_public_key(
    identity: &Identity,
) -> Result<Arc<CertifiedKey>, Box<dyn std::error::Error + Send + Sync>> {
    let pair = identity.ed25519()?;
    let der = KeypairBytes {
        secret_key: pair.private.to_bytes(),
        public_key: Some(PublicKeyBytes(pair.public.0)),
    }
    .to_pkcs8_der()?;
    let key = any_eddsa_type(&PrivatePkcs8KeyDer::from(der.as_bytes()))?;
    let spki = key
        .public_key()
        .ok_or_else(|| rustls::Error::General("missing Ed25519 SPKI".into()))?;
    Ok(Arc::new(CertifiedKey::new(
        vec![spki.as_ref().to_vec().into()],
        key,
    )))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::Storage;
    use ed25519::pkcs8::EncodePublicKey;
    use rustls::{
        SignatureScheme,
        client::{AlwaysResolvesClientRawPublicKeys, ResolvesClientCert},
        server::{AlwaysResolvesServerRawPublicKeys, ResolvesServerCert},
    };

    #[test]
    fn matches_ssh_key_and_signs() {
        let temp = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp.path().join("data")).unwrap();
        let identity = Identity::load_or_create(&storage).unwrap();
        let ssh = identity.public_key().key_data().ed25519().unwrap();
        let expected = PublicKeyBytes(ssh.0).to_public_key_der().unwrap();
        let tls = raw_public_key(&identity).unwrap();
        assert_eq!(tls.cert.len(), 1);
        assert_eq!(tls.cert[0].as_ref(), expected.as_bytes());
        let signer = tls.key.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
        let message = b"TLS signing test";
        let signature = signer.sign(message).unwrap();
        let signature = ed25519::Signature::from_slice(&signature).unwrap();
        ed25519_dalek::VerifyingKey::try_from(ssh)
            .unwrap()
            .verify_strict(message, &signature)
            .unwrap();
    }

    #[test]
    fn persistent_and_distinct_keys() {
        let temp = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp.path().join("data")).unwrap();
        let load = |storage: &Storage| {
            raw_public_key(&Identity::load_or_create(storage).unwrap()).unwrap()
        };
        let first = load(&storage);
        assert_eq!(first.cert, load(&storage).cert);
        assert_ne!(
            first.cert,
            load(&Storage::open(temp.path().join("other")).unwrap()).cert
        );
    }

    #[test]
    fn raw_key_resolvers() {
        let temp = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp.path().join("data")).unwrap();
        let tls = raw_public_key(&Identity::load_or_create(&storage).unwrap()).unwrap();
        let client = AlwaysResolvesClientRawPublicKeys::new(tls.clone());
        let server = AlwaysResolvesServerRawPublicKeys::new(tls.clone());
        assert!(client.only_raw_public_keys());
        assert!(server.only_raw_public_keys());
        let resolved = client.resolve(&[], &[SignatureScheme::ED25519]).unwrap();
        assert!(Arc::ptr_eq(&tls, &resolved));
    }
}

use ed25519::pkcs8::{DecodePublicKey, EncodePublicKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
    client::danger::HandshakeSignatureValid,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls13_signature_with_raw_key},
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::{
        AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use std::io;

#[derive(Debug)]
pub(super) struct PeerVerifier {
    local: [u8; 32],
    expected: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

pub(super) fn peer_key(der: &[u8]) -> Option<[u8; 32]> {
    let key = PublicKeyBytes::from_public_key_der(der).ok()?;
    if key.to_public_key_der().ok()?.as_bytes() != der {
        return None;
    }
    Some(key.0)
}

impl PeerVerifier {
    fn check(&self, key: &CertificateDer<'_>, chain: &[CertificateDer<'_>]) -> Result<(), Error> {
        let remote =
            peer_key(key.as_ref()).ok_or_else(|| Error::General("invalid peer SPKI".into()))?;
        if !chain.is_empty()
            || remote == self.local
            || self.expected.is_some_and(|expected| expected != remote)
        {
            return Err(Error::General("unexpected peer SPKI".into()));
        }
        Ok(())
    }
}

macro_rules! signature_checks {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.2 disabled".into()))
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            key: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.check(key, &[])?;
            if signature.scheme != SignatureScheme::ED25519 {
                return Err(Error::General("expected Ed25519 signature".into()));
            }
            verify_tls13_signature_with_raw_key(
                message,
                &key.as_ref().into(),
                signature,
                &self.provider.signature_verification_algorithms,
            )
        }
    };
}

impl ServerCertVerifier for PeerVerifier {
    signature_checks!();
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(key, chain)?;
        Ok(ServerCertVerified::assertion())
    }
}

impl ClientCertVerifier for PeerVerifier {
    signature_checks!();
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(key, chain)?;
        Ok(ClientCertVerified::assertion())
    }
}

fn ring_provider() -> Arc<CryptoProvider> {
    // Rustls 0.23.48 deprecated this constructor because ring lacks post-quantum
    // algorithms. It remains the explicit ring constructor in 0.23.49.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

pub(super) fn verifier(local: [u8; 32], expected: Option<[u8; 32]>) -> Arc<PeerVerifier> {
    Arc::new(PeerVerifier {
        local,
        expected,
        provider: ring_provider(),
    })
}

pub(super) fn configs(
    identity: &Identity,
) -> io::Result<(rustls::ClientConfig, rustls::ServerConfig)> {
    let key = raw_public_key(identity).map_err(io::Error::other)?;
    let provider = ring_provider();
    let pin = verifier(identity.ed25519().map_err(io::Error::other)?.public.0, None);
    let versions = &[&rustls::version::TLS13];
    let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(pin.clone())
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            key.clone(),
        )));
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(io::Error::other)?
        .with_client_cert_verifier(pin)
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(key)));
    client.alpn_protocols = vec![b"clipsync/1".to_vec()];
    server.alpn_protocols = client.alpn_protocols.clone();
    client.resumption = Resumption::disabled();
    client.enable_early_data = false;
    server.session_storage = Arc::new(NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    server.max_early_data_size = 0;
    Ok((client, server))
}

#[cfg(all(test, unix))]
#[test]
fn rejects_invalid_signature_and_spki() {
    use rustls::internal::msgs::codec::Codec;
    let dir = tempfile::tempdir().unwrap();
    let storage = crate::Storage::open(dir.path().join("data")).unwrap();
    let identity = Identity::load_or_create(&storage).unwrap();
    let tls = raw_public_key(&identity).unwrap();
    let key = &tls.cert[0];
    let pin = PeerVerifier {
        local: [0; 32],
        expected: None,
        provider: ring_provider(),
    };
    let signer = tls.key.choose_scheme(&[SignatureScheme::ED25519]).unwrap();
    let mut encoded = vec![8, 7, 0, 64];
    encoded.extend(signer.sign(b"test").unwrap());
    let signature = DigitallySignedStruct::read_bytes(&encoded).unwrap();
    assert!(ServerCertVerifier::verify_tls13_signature(&pin, b"test", key, &signature).is_ok());
    assert!(
        ServerCertVerifier::verify_tls13_signature(&pin, b"tampered", key, &signature).is_err()
    );
    assert!(ClientCertVerifier::verify_tls13_signature(&pin, b"test", key, &signature).is_ok());
    assert!(
        ClientCertVerifier::verify_tls13_signature(&pin, b"tampered", key, &signature).is_err()
    );
    assert!(pin.check(&CertificateDer::from(vec![0]), &[]).is_err());
    assert!(pin.check(key, &[]).is_ok());
    assert!(
        verifier(identity.ed25519().unwrap().public.0, None)
            .check(key, &[])
            .is_err()
    );
    assert!(
        ClientCertVerifier::verify_client_cert(
            verifier(identity.ed25519().unwrap().public.0, None).as_ref(),
            key,
            &[],
            UnixTime::now()
        )
        .is_err()
    );
    let mut parameters = key.as_ref().to_vec();
    parameters[1] += 2;
    parameters[3] += 2;
    parameters.splice(9..9, [5, 0]);
    assert!(pin.check(&parameters.into(), &[]).is_err());
    for index in [1, 8, 10, 11] {
        let mut der = key.as_ref().to_vec();
        der[index] ^= 1;
        assert!(pin.check(&der.into(), &[]).is_err());
    }
    let mut der = key.as_ref().to_vec();
    der.push(0);
    assert!(pin.check(&der.into(), &[]).is_err());
    assert!(pin.check(key, std::slice::from_ref(key)).is_err());
}

#[cfg(all(test, unix))]
#[test]
fn disables_resumption_and_early_data() {
    let dir = tempfile::tempdir().unwrap();
    let storage = crate::Storage::open(dir.path().join("data")).unwrap();
    let identity = Identity::load_or_create(&storage).unwrap();
    let (client, server) = configs(&identity).unwrap();
    assert!(!client.enable_early_data);
    assert_eq!(server.max_early_data_size, 0);
    assert_eq!(server.send_tls13_tickets, 0);
    assert!(!server.session_storage.can_cache());
    assert!(!server.ticketer.enabled());
}
