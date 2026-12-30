use super::*;
use crate::{TrustStatus, transport::Endpoint};
use PeerTrust::{Trusted, Unknown};
use std::fs;

struct Device {
    dir: tempfile::TempDir,
    identity: Identity,
    coordinator: PairingCoordinator,
}

impl Device {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity =
            Identity::load_or_create(&Storage::open(dir.path().join("storage")).unwrap()).unwrap();
        Self {
            dir,
            identity,
            coordinator: PairingCoordinator::new(),
        }
    }

    fn storage(&self) -> Storage {
        Storage::open(self.dir.path().join("storage")).unwrap()
    }

    fn endpoint(&self) -> Endpoint {
        let identity = Identity::load_or_create(&self.storage()).unwrap();
        assert_eq!(identity.public_key(), self.identity.public_key());
        Endpoint::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap()
    }

    fn store(&self) -> TrustStore {
        TrustStore::open(&self.storage()).unwrap()
    }

    fn check(&self, peer: &Self, expected: TrustStatus) {
        let store = self.store();
        assert_eq!(
            store.status(self.identity.public_key()).unwrap(),
            TrustStatus::Unknown
        );
        assert_eq!(store.status(peer.identity.public_key()).unwrap(), expected);
    }
}

async fn evaluate(
    a: &Device,
    b: &Device,
) -> (
    io::Result<EvaluatedConnection>,
    io::Result<EvaluatedConnection>,
) {
    assert_ne!(a.identity.public_key(), b.identity.public_key());
    let (left, right) = pair(&a.endpoint(), &b.endpoint()).await;
    assert_eq!(
        left.peer_public_key().key_data(),
        b.identity.public_key().key_data()
    );
    assert_eq!(
        right.peer_public_key().key_data(),
        a.identity.public_key().key_data()
    );
    let (a, b) = (a.storage(), b.storage());
    tokio::join!(left.evaluate(&a), right.evaluate(&b))
}

async fn exchange(
    a: &Device,
    b: &Device,
    local: PeerTrust,
    remote: PeerTrust,
) -> (TrustExchange, TrustExchange) {
    let (left, right) = evaluate(a, b).await;
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_eq!((left.trust(), right.trust()), (local, remote));
    let (left, right) = tokio::join!(left.establish_control(), right.establish_control());
    let (left, right) = tokio::join!(
        left.unwrap().exchange_trust(),
        right.unwrap().exchange_trust()
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    for (side, own, other) in [(&left, local, remote), (&right, remote, local)] {
        assert_eq!(side.local_trust(), own);
        assert_eq!(side.remote_trust(), other);
        assert_eq!(side.pairing_required(), own == Unknown || other == Unknown);
    }
    (left, right)
}

async fn confirm(
    a: &Device,
    b: &Device,
    local: PeerTrust,
    remote: PeerTrust,
) -> (ConfirmedPairing, ConfirmedPairing) {
    let states = exchange(a, b, local, remote).await;
    let (left, right) = verify_with(states, &a.coordinator, &b.coordinator).await;
    assert!(left.display_code().is_none());
    let code = right.display_code().unwrap();
    let (left, right) = tokio::join!(
        left.confirm(submit(code)),
        right.confirm(async { PairingDecision::Approve })
    );
    (left.unwrap(), right.unwrap())
}

async fn complete(
    a: &Device,
    b: &Device,
    local: PeerTrust,
    remote: PeerTrust,
) -> (PairedConnection, PairedConnection) {
    let (left, right) = confirm(a, b, local, remote).await;
    let (left, right) = tokio::join!(left.persist_trust(), right.persist_trust());
    let paired = (left.unwrap(), right.unwrap());
    for (device, peer) in [(a, b), (b, a)] {
        assert!(!device.coordinator.occupied());
        assert!(!device.coordinator.cooling_down());
        device.check(peer, TrustStatus::Trusted);
    }
    paired
}

async fn reconnect(a: &Device, b: &Device) {
    let (left, right) = exchange(a, b, Trusted, Trusted).await;
    for (state, device) in [(left, a), (right, b)] {
        let error = state
            .authorize_pairing(&device.coordinator, approve())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

async fn cooldown(a: &Device, b: &Device) {
    // A blocking persistence worker can retain its permit after the caller fails.
    timeout(LIMIT, async {
        while a.coordinator.occupied() || b.coordinator.occupied() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("pairing permits still occupied after failure");
    assert!(a.coordinator.cooling_down());
    assert!(b.coordinator.cooling_down());
}

async fn expire_cooldown() {
    // Advance only between connections, with no live transport owners.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn first_pairing_and_trusted_reconnect() {
    timeout(Duration::from_secs(30), async {
        let (a, b) = (Device::new(), Device::new());
        drop(complete(&a, &b, Unknown, Unknown).await);
        reconnect(&a, &b).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn partial_storage_failure_and_recovery() {
    timeout(Duration::from_secs(30), async {
        for reverse in [false, true] {
            let (a, b) = (Device::new(), Device::new());
            let (left, right) = confirm(&a, &b, Unknown, Unknown).await;
            let blocked = b.dir.path().join("storage").join("trusted_keys");
            fs::create_dir(&blocked).unwrap();
            let (persist_a, _) = left.workers();
            let (persist_b, _) = right.workers();
            let (done, wait) = oneshot::channel();
            let (first, second) = tokio::join!(
                left.persist(LIMIT, move || {
                    persist_a()?;
                    done.send(()).unwrap();
                    Ok(())
                }),
                right.persist(LIMIT, move || {
                    wait.blocking_recv().unwrap();
                    persist_b()
                })
            );
            assert!(first.is_err());
            assert!(
                second
                    .err()
                    .unwrap()
                    .get_ref()
                    .unwrap()
                    .is::<crate::TrustError>()
            );
            cooldown(&a, &b).await;
            fs::remove_dir(blocked).unwrap();
            a.check(&b, TrustStatus::Trusted);
            b.check(&a, TrustStatus::Unknown);
            let path = a.dir.path().join("storage").join("trusted_keys");
            let original = fs::read(&path).unwrap();
            expire_cooldown().await;
            if reverse {
                drop(complete(&b, &a, Unknown, Trusted).await);
            } else {
                drop(complete(&a, &b, Trusted, Unknown).await);
            }
            assert_eq!(fs::read(path).unwrap(), original);
            reconnect(&a, &b).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn disconnect_after_both_writes() {
    timeout(Duration::from_secs(30), async {
        let (a, b) = (Device::new(), Device::new());
        let (left, right) = confirm(&a, &b, Unknown, Unknown).await;
        let (persist_a, _) = left.workers();
        let (persist_b, _) = right.workers();
        let connection = right._control.owner.0.connection.connection().clone();
        let (done, wait) = oneshot::channel();
        let (first, second) = tokio::join!(
            left.persist(LIMIT, move || {
                persist_a()?;
                done.send(()).unwrap();
                Ok(())
            }),
            right.persist(LIMIT, move || {
                wait.blocking_recv().unwrap();
                persist_b()?;
                connection.close(CONTROL_FAILED.into(), b"interrupted");
                Ok(())
            })
        );
        // B closes before its worker returns, so A cannot receive B's Success.
        assert!(first.is_err());
        assert!(second.is_err());
        cooldown(&a, &b).await;
        a.check(&b, TrustStatus::Trusted);
        b.check(&a, TrustStatus::Trusted);
        reconnect(&a, &b).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revocation_blocks_both_directions() {
    timeout(Duration::from_secs(30), async {
        let (a, b) = (Device::new(), Device::new());
        drop(complete(&a, &b, Unknown, Unknown).await);
        assert!(a.store().revoke(b.identity.public_key()).unwrap());
        for reverse in [false, true] {
            let (local, remote) = if reverse {
                let (remote, local) = evaluate(&b, &a).await;
                (local, remote)
            } else {
                evaluate(&a, &b).await
            };
            assert_eq!(local.err().unwrap().to_string(), "peer revoked");
            let remote = remote.unwrap();
            assert_eq!(remote.trust(), Trusted);
            let quinn::ConnectionError::ApplicationClosed(close) =
                remote.connection.connection().closed().await
            else {
                panic!("expected revocation close");
            };
            assert_eq!(close.error_code, PEER_REVOKED.into());
            a.check(&b, TrustStatus::Revoked);
            b.check(&a, TrustStatus::Trusted);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_code_cooldown_and_retry() {
    timeout(Duration::from_secs(30), async {
        let (a, b) = (Device::new(), Device::new());
        let states = exchange(&a, &b, Unknown, Unknown).await;
        let (left, right) = verify_with(states, &a.coordinator, &b.coordinator).await;
        let connection = left.control.owner.0.connection.connection().clone();
        let wrong = if right.display_code().unwrap() == "000 000" {
            "111 111"
        } else {
            "000 000"
        };
        let (left, right) = tokio::join!(
            left.confirm(submit(wrong.into())),
            right.confirm(async { PairingDecision::Approve })
        );
        assert_eq!(left.err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        assert!(right.is_err());
        connection.closed().await;
        assert!(connection.open_bi().await.is_err());
        cooldown(&a, &b).await;
        a.check(&b, TrustStatus::Unknown);
        b.check(&a, TrustStatus::Unknown);
        let (left, right) = exchange(&a, &b, Unknown, Unknown).await;
        let (left, right) = tokio::join!(
            left.authorize_pairing(&a.coordinator, approve()),
            right.authorize_pairing(&b.coordinator, approve())
        );
        assert_eq!(left.err().unwrap().kind(), io::ErrorKind::WouldBlock);
        assert!(right.is_err());
        expire_cooldown().await;
        drop(complete(&a, &b, Unknown, Unknown).await);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn successive_peers_share_coordinator() {
    timeout(Duration::from_secs(30), async {
        let (a, b, c) = (Device::new(), Device::new(), Device::new());
        let earlier = complete(&a, &b, Unknown, Unknown).await;
        let (left, right) = confirm(&a, &c, Unknown, Unknown).await;
        drop(earlier);
        assert!(a.coordinator.occupied());
        let (left, right) = tokio::join!(left.persist_trust(), right.persist_trust());
        drop((left.unwrap(), right.unwrap()));
        assert!(!a.coordinator.occupied());
        assert!(!a.coordinator.cooling_down());
        a.check(&b, TrustStatus::Trusted);
        a.check(&c, TrustStatus::Trusted);
        c.check(&a, TrustStatus::Trusted);
        b.check(&a, TrustStatus::Trusted);
        b.check(&c, TrustStatus::Unknown);
        c.check(&b, TrustStatus::Unknown);
        assert_eq!(a.store().trusted_keys().unwrap().count(), 2);
    })
    .await
    .unwrap();
}
