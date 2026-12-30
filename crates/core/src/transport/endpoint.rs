use super::tls;
use crate::Identity;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

pub struct Endpoint {
    endpoint: quinn::Endpoint,
    client: rustls::ClientConfig,
    local: [u8; 32],
}

/// A cryptographically authenticated peer. Trust and group admission require separate decisions.
pub struct Connection {
    pub(super) local: [u8; 32],
    peer_key: [u8; 32],
    connection: quinn::Connection,
}

impl Connection {
    pub(super) fn close(&self, code: u32, reason: &[u8]) {
        self.connection.close(code.into(), reason);
    }

    pub fn peer_key(&self) -> [u8; 32] {
        self.peer_key
    }

    pub(super) fn connection(&self) -> &quinn::Connection {
        &self.connection
    }
}

#[cfg(not(test))]
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(1);

#[cfg(not(test))]
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(test)]
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_millis(250);

fn transport(remote_bidi: u32) -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config
        .max_idle_timeout(Some(
            IDLE_TIMEOUT.try_into().expect("valid QUIC idle timeout"),
        ))
        .keep_alive_interval(Some(KEEP_ALIVE_INTERVAL))
        .max_concurrent_bidi_streams(remote_bidi.into())
        .max_concurrent_uni_streams(0u32.into());
    Arc::new(config)
}

impl Endpoint {
    pub fn bind(addr: SocketAddr, identity: &Identity) -> io::Result<Self> {
        let (client, server) = tls::configs(identity)?;
        let server = QuicServerConfig::try_from(server).map_err(io::Error::other)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(server));
        config.transport_config(transport(1));
        let endpoint = quinn::Endpoint::server(config, addr)?;
        Ok(Self {
            endpoint,
            client,
            local: identity.ed25519().map_err(io::Error::other)?.public.0,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Authenticates the remote server. Success does not guarantee that the server
    /// has accepted the client's identity or authorized application communication.
    /// Without a pin, proof of possession identifies the presented key but does
    /// not establish that the peer is the intended device.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected: Option<[u8; 32]>,
    ) -> io::Result<Connection> {
        if expected == Some(self.local) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local identity cannot be pinned",
            ));
        }
        let mut client = self.client.clone();
        client
            .dangerous()
            .set_certificate_verifier(tls::verifier(self.local, expected));
        let crypto = QuicClientConfig::try_from(client).map_err(io::Error::other)?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(transport(0));
        let connecting = self
            .endpoint
            .connect_with(config, addr, "clipsync.invalid")
            .map_err(io::Error::other)?;
        authenticated(connecting, self.local).await
    }

    pub async fn accept(&self) -> io::Result<Connection> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "endpoint closed"))?;
        authenticated(incoming.accept().map_err(io::Error::other)?, self.local).await
    }

    pub async fn close(&self) {
        self.endpoint.close(super::SHUTDOWN.into(), b"shutdown");
        self.endpoint.wait_idle().await;
    }
}

async fn authenticated(connecting: quinn::Connecting, local: [u8; 32]) -> io::Result<Connection> {
    let connection = connecting.await.map_err(io::Error::other)?;
    let key = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|keys| match keys.as_slice() {
            [key] => tls::peer_key(key.as_ref()),
            _ => None,
        });
    let Some(key) = key else {
        connection.close(super::INVALID_IDENTITY.into(), b"invalid identity");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or invalid peer SPKI",
        ));
    };
    Ok(Connection {
        local,
        peer_key: key,
        connection,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::Storage;
    use rustls::{SignatureScheme, client::ResolvesClientCert, sign::CertifiedKey};
    use std::time::Duration;

    fn identity() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(&Storage::open(dir.path().join("data")).unwrap()).unwrap()
    }
    fn key(id: &Identity) -> [u8; 32] {
        id.ed25519().unwrap().public.0
    }
    fn bind(id: &Identity) -> Endpoint {
        Endpoint::bind("127.0.0.1:0".parse().unwrap(), id).unwrap()
    }

    #[tokio::test]
    async fn mutual_authentication() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let a = identity();
            let b = identity();
            let client = bind(&a);
            let server = bind(&b);
            let (out, incoming) = tokio::join!(
                client.connect(server.local_addr().unwrap(), None),
                server.accept()
            );
            let out = out.unwrap();
            let incoming = incoming.unwrap();
            assert_eq!(out.peer_key(), key(&b));
            assert_eq!(incoming.peer_key(), key(&a));
            let (mut send, mut reply) = out.connection().open_bi().await.unwrap();
            send.write_all(b"hello").await.unwrap();
            send.finish().unwrap();
            let (mut response, mut recv) = incoming.connection().accept_bi().await.unwrap();
            assert_eq!(recv.read_to_end(16).await.unwrap(), b"hello");
            response.write_all(b"reply").await.unwrap();
            response.finish().unwrap();
            assert_eq!(reply.read_to_end(16).await.unwrap(), b"reply");
            tokio::join!(client.close(), server.close());
            assert!(server.accept().await.is_err());
        })
        .await
        .unwrap()
    }

    #[derive(Debug)]
    struct Anonymous;
    impl ResolvesClientCert for Anonymous {
        fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
            None
        }
        fn has_certs(&self) -> bool {
            false
        }
        fn only_raw_public_keys(&self) -> bool {
            true
        }
    }

    fn assert_tls_rejection(result: io::Result<Connection>) {
        let error = result.err().expect("unexpected handshake success");
        match error
            .get_ref()
            .and_then(|e| e.downcast_ref::<quinn::ConnectionError>())
        {
            Some(quinn::ConnectionError::TransportError(e)) => {
                assert!((0x100..=0x1ff).contains(&u64::from(e.code)))
            }
            other => panic!("expected TLS alert, got {other:?}"),
        }
    }

    async fn handshake(
        client: &Endpoint,
        server: &Endpoint,
        expected: Option<[u8; 32]>,
    ) -> (io::Result<Connection>, io::Result<Connection>) {
        let addr = server.local_addr().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client.connect(addr, expected), server.accept())
        })
        .await
        .expect("handshake timed out")
    }

    #[tokio::test]
    async fn rejects_incorrect_server_pin() {
        let a = identity();
        let b = identity();
        let client = bind(&a);
        let server = bind(&b);
        let (result, _) = handshake(&client, &server, Some(key(&identity()))).await;
        assert_tls_rejection(result);
    }

    #[tokio::test]
    async fn rejects_self_connections() {
        let a = identity();
        let client = bind(&a);
        let server = bind(&a);
        let (out, incoming) = handshake(&client, &server, None).await;
        assert_tls_rejection(out);
        let error = incoming.err().expect("unexpected handshake success");
        assert!(matches!(
            error.get_ref().and_then(|e| e.downcast_ref::<quinn::ConnectionError>()),
            Some(quinn::ConnectionError::ConnectionClosed(close))
                if (0x100..=0x1ff).contains(&u64::from(close.error_code))
        ));
        let result = client
            .connect(server.local_addr().unwrap(), Some(key(&a)))
            .await;
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn independent_connections() {
        let (a, b, c) = (identity(), identity(), identity());
        let (first, listener, second) = (bind(&a), bind(&b), bind(&c));
        let (pinned, unpinned) = tokio::join!(
            handshake(&first, &listener, Some(key(&b))),
            handshake(&second, &listener, None)
        );
        assert_eq!(pinned.0.unwrap().peer_key(), key(&b));
        assert_eq!(unpinned.0.unwrap().peer_key(), key(&b));
        let mut peers = [pinned.1.unwrap().peer_key(), unpinned.1.unwrap().peer_key()];
        peers.sort();
        let mut expected = [key(&a), key(&c)];
        expected.sort();
        assert_eq!(peers, expected);
        let (good, bad) = tokio::join!(
            handshake(&first, &listener, Some(key(&b))),
            handshake(&first, &second, Some(key(&b)))
        );
        assert_eq!(good.0.unwrap().peer_key(), key(&b));
        assert_eq!(good.1.unwrap().peer_key(), key(&a));
        assert_tls_rejection(bad.0);
    }

    async fn reject_modified_client(modify: impl FnOnce(&mut rustls::ClientConfig)) {
        let a = identity();
        let b = identity();
        let mut client = bind(&a);
        modify(&mut client.client);
        let server = bind(&b);
        let (_, result) = handshake(&client, &server, None).await;
        assert_tls_rejection(result);
    }

    #[tokio::test]
    async fn rejects_anonymous_client() {
        reject_modified_client(|config| {
            config.client_auth_cert_resolver = Arc::new(Anonymous);
        })
        .await;
    }

    #[tokio::test]
    async fn rejects_incompatible_alpn() {
        reject_modified_client(|config| {
            config.alpn_protocols = vec![b"other".to_vec()];
        })
        .await;
    }
}

#[cfg(all(test, unix))]
pub(super) mod authorization_tests {
    use super::*;
    use crate::{Storage, TrustStatus, TrustStore, transport::PeerTrust};
    use std::{fs, time::Duration};
    use tempfile::TempDir;

    pub(in crate::transport) fn setup() -> (TempDir, Storage, Identity, Endpoint, Endpoint) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("client")).unwrap();
        let client = Identity::load_or_create(&storage).unwrap();
        let server =
            Identity::load_or_create(&Storage::open(dir.path().join("server")).unwrap()).unwrap();
        let addr = "127.0.0.1:0".parse().unwrap();
        let listener = Endpoint::bind(addr, &server).unwrap();
        (
            dir,
            storage,
            server,
            Endpoint::bind(addr, &client).unwrap(),
            listener,
        )
    }

    pub(in crate::transport) async fn pair(
        client: &Endpoint,
        server: &Endpoint,
    ) -> (Connection, Connection) {
        let (out, incoming) = tokio::join!(
            client.connect(server.local_addr().unwrap(), None),
            server.accept()
        );
        (out.unwrap(), incoming.unwrap())
    }

    #[tokio::test]
    async fn authorization_requires_existing_matching_private_identity() {
        let (dir, storage, server, client, listener) = setup();
        let other = Storage::open(dir.path().join("server")).unwrap();
        let empty = Storage::open(dir.path().join("empty")).unwrap();
        let (out, incoming) = pair(&client, &listener).await;
        assert!(out.evaluate(&storage).await.is_ok());
        drop(incoming);
        let private = other.root().join("identity");
        let before = fs::read(&private).unwrap();
        let public = other.root().join("identity.pub");
        let substituted = fs::read(storage.root().join("identity.pub")).unwrap();
        fs::write(&public, &substituted).unwrap();
        for target in [&other, &empty] {
            let (out, incoming) = pair(&client, &listener).await;
            identity_rejected(out, incoming, target).await;
        }
        assert!(fs::read(private).unwrap() == before);
        assert_eq!(fs::read(public).unwrap(), substituted);
        assert!(!empty.root().join("identity").exists());
        assert!(!empty.root().join("trust.lock").exists());
        assert!(!other.root().join("trust.lock").exists());
        let private = storage.root().join("identity");
        fs::remove_file(&private).unwrap();
        let (out, incoming) = pair(&client, &listener).await;
        identity_rejected(out, incoming, &storage).await;
        assert!(!private.exists());
        fs::write(&private, b"invalid").unwrap();
        let (out, incoming) = pair(&client, &listener).await;
        identity_rejected(out, incoming, &storage).await;
        assert_eq!(fs::read(private).unwrap(), b"invalid");
        assert_eq!(
            TrustStore::open(&other)
                .unwrap()
                .status(server.public_key())
                .unwrap(),
            TrustStatus::Unknown
        );
    }

    #[tokio::test]
    async fn evaluates_both_directions_and_observes_changes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_dir, storage, server, client, listener) = setup();
            let key = server.public_key();
            let (out, incoming) = pair(&client, &listener).await;
            let server_storage = Storage::open(_dir.path().join("server")).unwrap();
            let unknown = out.evaluate(&storage).await.unwrap();
            assert_eq!(unknown.trust(), PeerTrust::Unknown);
            assert_eq!(
                incoming.evaluate(&server_storage).await.unwrap().trust(),
                PeerTrust::Unknown
            );
            let mut store = TrustStore::open(&storage).unwrap();
            assert_eq!(store.status(key).unwrap(), TrustStatus::Unknown);
            assert!(store.trust(key).unwrap());
            let (out, incoming) = pair(&client, &listener).await;
            TrustStore::open(&server_storage)
                .unwrap()
                .trust(Identity::load_or_create(&storage).unwrap().public_key())
                .unwrap();
            assert_eq!(
                incoming.evaluate(&server_storage).await.unwrap().trust(),
                PeerTrust::Trusted
            );
            let trusted = out.evaluate(&storage).await.unwrap();
            assert_eq!(trusted.trust(), PeerTrust::Trusted);
            assert_eq!(trusted.peer_key(), server.ed25519().unwrap().public.0);
            assert_eq!(
                TrustStore::open(&storage).unwrap().status(key).unwrap(),
                TrustStatus::Trusted
            );
            let (out, incoming) = pair(&client, &listener).await;
            assert!(store.revoke(key).unwrap());
            rejected(out, incoming, &storage, 2).await;
            assert_eq!(
                TrustStore::open(&storage).unwrap().status(key).unwrap(),
                TrustStatus::Revoked
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_closes_pending_connection() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_dir, storage, _, client, listener) = setup();
            let (out, incoming) = pair(&client, &listener).await;
            TrustStore::open(&storage).unwrap();
            let lock = fs::File::open(storage.root().join("trust.lock")).unwrap();
            lock.lock().unwrap();
            let mut evaluation = Box::pin(out.evaluate(&storage));
            let poll = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(evaluation.as_mut(), cx))
            })
            .await;
            assert!(poll.is_pending());
            drop(evaluation);
            assert!(matches!(
                incoming.connection().closed().await,
                quinn::ConnectionError::ApplicationClosed(_)
            ));
        })
        .await
        .unwrap();
    }

    async fn identity_rejected(local: Connection, remote: Connection, storage: &Storage) {
        let error = local.evaluate(storage).await.err().unwrap();
        assert!(
            error.kind() == io::ErrorKind::PermissionDenied
                || error.get_ref().unwrap().is::<crate::IdentityError>()
        );
        assert_rejected(remote, 3).await;
    }

    async fn rejected(local: Connection, remote: Connection, storage: &Storage, code: u32) {
        let error = local.evaluate(storage).await.err().unwrap();
        if code == 2 {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        } else {
            assert!(error.get_ref().unwrap().is::<crate::TrustError>());
        }
        assert_rejected(remote, code).await;
    }

    async fn assert_rejected(remote: Connection, code: u32) {
        let quinn::ConnectionError::ApplicationClosed(close) = remote.connection().closed().await
        else {
            panic!("expected application close");
        };
        assert_eq!(close.error_code, code.into());
        assert_eq!(&close.reason[..], b"rejected");
    }

    #[tokio::test]
    async fn rejects_overlap_corruption_and_inaccessible_store() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_dir, storage, server, client, listener) = setup();
            let key = server.public_key();
            let mut store = TrustStore::open(&storage).unwrap();
            store.trust(key).unwrap();
            let trusted = storage.root().join("trusted_keys");
            let revoked = storage.root().join("revoked_keys");
            fs::copy(&trusted, &revoked).unwrap();
            let (out, incoming) = pair(&client, &listener).await;
            rejected(out, incoming, &storage, 2).await;
            fs::write(&revoked, b"invalid").unwrap();
            let (out, incoming) = pair(&client, &listener).await;
            rejected(out, incoming, &storage, 3).await;
            fs::remove_file(&revoked).unwrap();
            fs::create_dir(&revoked).unwrap();
            let (out, incoming) = pair(&client, &listener).await;
            rejected(out, incoming, &storage, 3).await;
        })
        .await
        .unwrap();
    }
}
