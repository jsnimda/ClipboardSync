use super::Connection;
use crate::{Identity, Storage, TrustStatus, TrustStore};
use ssh_key::{PublicKey, public::Ed25519PublicKey};
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTrust {
    Trusted,
    Unknown,
}

/// Local trust at evaluation time. This grants no group admission, guarantees
/// no future trust, and says nothing about the remote peer's decision.
pub struct EvaluatedConnection {
    pub(super) connection: Connection,
    pub(super) storage: Storage,
    trust: PeerTrust,
}

impl EvaluatedConnection {
    pub fn peer_key(&self) -> [u8; 32] {
        self.connection.peer_key()
    }

    pub fn trust(&self) -> PeerTrust {
        self.trust
    }
}

impl Connection {
    pub(super) fn peer_public_key(&self) -> PublicKey {
        PublicKey::from(Ed25519PublicKey(self.peer_key()))
    }

    /// Requires an existing private identity matching the authenticated local key.
    /// Consume an authenticated connection and evaluate a fresh local snapshot.
    pub async fn evaluate(self, storage: &Storage) -> io::Result<EvaluatedConnection> {
        let key = self.peer_public_key();
        let local = self.local;
        let storage = storage.clone();
        // Only the future owns the connection. Cancellation drops the last
        // Quinn handle even if the blocking read continues.
        let context = storage.clone();
        let result = tokio::task::spawn_blocking(move || {
            Identity::validate_existing(&context, local)?;
            TrustStore::open(&context)
                .and_then(|store| store.status(&key))
                .map_err(io::Error::other)
        })
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);

        let trust = match result {
            Ok(TrustStatus::Trusted) => PeerTrust::Trusted,
            Ok(TrustStatus::Unknown) => PeerTrust::Unknown,
            Ok(TrustStatus::Revoked) => {
                self.close(super::PEER_REVOKED, b"rejected");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "peer revoked",
                ));
            }
            Err(error) => {
                self.close(super::TRUST_FAILED, b"rejected");
                return Err(error);
            }
        };
        Ok(EvaluatedConnection {
            connection: self,
            storage,
            trust,
        })
    }
}
