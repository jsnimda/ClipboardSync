use super::tls;
use crate::Identity;
use ed25519::pkcs8::{DecodePublicKey, PublicKeyBytes};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;
use std::{io, net::SocketAddr, sync::Arc};

pub struct Endpoint(quinn::Endpoint);

pub struct Connection {
    peer_key: [u8; 32],
    connection: quinn::Connection,
}

impl Connection {
    pub fn peer_key(&self) -> [u8; 32] {
        self.peer_key
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }
}

impl Endpoint {
    pub fn bind(addr: SocketAddr, identity: &Identity, peer: [u8; 32]) -> io::Result<Self> {
        let (client, server) = tls::configs(identity, peer)?;
        let server = QuicServerConfig::try_from(server).map_err(io::Error::other)?;
        let client = QuicClientConfig::try_from(client).map_err(io::Error::other)?;
        let mut endpoint =
            quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(server)), addr)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(client)));
        Ok(Self(endpoint))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// Authenticates the remote server. Success does not guarantee that the server
    /// has accepted the client's identity or authorized application communication.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<Connection> {
        let connecting = self
            .0
            .connect(addr, "clipsync.invalid")
            .map_err(io::Error::other)?;
        authenticated(connecting).await
    }

    pub async fn accept(&self) -> io::Result<Connection> {
        let incoming = self
            .0
            .accept()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "endpoint closed"))?;
        authenticated(incoming.accept().map_err(io::Error::other)?).await
    }

    pub async fn close(&self) {
        self.0.close(0u32.into(), b"shutdown");
        self.0.wait_idle().await;
    }
}

async fn authenticated(connecting: quinn::Connecting) -> io::Result<Connection> {
    let connection = connecting.await.map_err(io::Error::other)?;
    let key = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .and_then(|keys| match keys.as_slice() {
            [key] => PublicKeyBytes::from_public_key_der(key.as_ref()).ok(),
            _ => None,
        });
    let Some(key) = key else {
        connection.close(1u32.into(), b"invalid identity");
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or invalid peer SPKI",
        ));
    };
    Ok(Connection {
        peer_key: key.0,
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
    fn bind(id: &Identity, peer: &Identity) -> Endpoint {
        Endpoint::bind("127.0.0.1:0".parse().unwrap(), id, key(peer)).unwrap()
    }

    async fn transfer(from: &Connection, to: &Connection, payload: &[u8]) {
        let mut send = from.connection().open_uni().await.unwrap();
        send.write_all(payload).await.unwrap();
        send.finish().unwrap();
        let mut recv = to.connection().accept_uni().await.unwrap();
        assert_eq!(recv.read_to_end(16).await.unwrap(), payload);
    }

    #[tokio::test]
    async fn mutual_authentication() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let a = identity();
            let b = identity();
            let client = bind(&a, &b);
            let server = bind(&b, &a);
            let (out, incoming) = tokio::join!(
                client.connect(server.local_addr().unwrap()),
                server.accept()
            );
            let out = out.unwrap();
            let incoming = incoming.unwrap();
            assert_eq!(out.peer_key(), key(&b));
            assert_eq!(incoming.peer_key(), key(&a));
            transfer(&out, &incoming, b"hello").await;
            transfer(&incoming, &out, b"reply").await;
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
    ) -> (io::Result<Connection>, io::Result<Connection>) {
        let addr = server.local_addr().unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client.connect(addr), server.accept())
        })
        .await
        .expect("handshake timed out")
    }

    #[tokio::test]
    async fn rejects_incorrect_server_pin() {
        let a = identity();
        let b = identity();
        let client = bind(&a, &identity());
        let server = bind(&b, &a);
        let (result, _) = handshake(&client, &server).await;
        assert_tls_rejection(result);
    }

    #[tokio::test]
    async fn rejects_incorrect_client_pin() {
        let a = identity();
        let b = identity();
        let client = bind(&a, &b);
        let server = bind(&b, &identity());
        let (_, result) = handshake(&client, &server).await;
        assert_tls_rejection(result);
    }

    #[test]
    fn rejects_self_pin() {
        let a = identity();
        let result = Endpoint::bind("127.0.0.1:0".parse().unwrap(), &a, key(&a));
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
    }

    async fn reject_modified_client(modify: impl FnOnce(&mut rustls::ClientConfig)) {
        let a = identity();
        let b = identity();
        let (mut config, _) = tls::configs(&a, key(&b)).unwrap();
        modify(&mut config);
        let mut client = bind(&a, &b);
        client
            .0
            .set_default_client_config(quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from(config).unwrap(),
            )));
        let server = bind(&b, &a);
        let (_, result) = handshake(&client, &server).await;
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
