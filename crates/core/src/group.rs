use std::{collections::BTreeSet, io};

/// Canonical Ed25519 public key bytes. Possession of an ID implies no trust.
pub type DeviceId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupSessionId([u8; 32]);

impl GroupSessionId {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0; 32];
        ssh_key::getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MembershipEpoch(u64);

impl MembershipEpoch {
    pub const INITIAL: Self = Self(0);

    pub fn value(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipSnapshot {
    session_id: GroupSessionId,
    epoch: MembershipEpoch,
    members: BTreeSet<DeviceId>,
}

impl MembershipSnapshot {
    fn new(
        session_id: GroupSessionId,
        epoch: MembershipEpoch,
        members: BTreeSet<DeviceId>,
    ) -> io::Result<Self> {
        if members.is_empty() || (members.len() == 1) != (epoch == MembershipEpoch::INITIAL) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid membership size or epoch",
            ));
        }
        Ok(Self {
            session_id,
            epoch,
            members,
        })
    }

    pub fn session_id(&self) -> GroupSessionId {
        self.session_id
    }

    pub fn epoch(&self) -> MembershipEpoch {
        self.epoch
    }

    pub fn members(&self) -> &BTreeSet<DeviceId> {
        &self.members
    }

    pub fn contains(&self, device: &DeviceId) -> bool {
        self.members.contains(device)
    }

    pub fn member_count(&self) -> usize {
        self.members.len()
    }
}

#[derive(Debug)]
pub struct Group {
    local_device: DeviceId,
    snapshot: MembershipSnapshot,
}

impl Group {
    pub fn new(local_device: DeviceId) -> io::Result<Self> {
        let snapshot = MembershipSnapshot::new(
            GroupSessionId::generate()?,
            MembershipEpoch::INITIAL,
            BTreeSet::from([local_device]),
        )?;
        Ok(Self {
            local_device,
            snapshot,
        })
    }

    pub fn local_device(&self) -> DeviceId {
        self.local_device
    }

    pub fn snapshot(&self) -> &MembershipSnapshot {
        &self.snapshot
    }

    pub fn is_singleton(&self) -> bool {
        self.snapshot.member_count() == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: DeviceId = [1; 32];
    const B: DeviceId = [2; 32];

    #[test]
    fn device_ids_compare_by_key_bytes() {
        assert_eq!(A, [1; 32]);
        assert!(A < B);
    }

    #[test]
    fn session_bytes_round_trip() {
        let generated = GroupSessionId::generate().unwrap();
        assert_eq!(GroupSessionId::from_bytes(*generated.as_bytes()), generated);
        assert_eq!(GroupSessionId::from_bytes(A).as_bytes(), &A);
    }

    #[test]
    fn singleton_includes_only_local_device() {
        let group = Group::new(A).unwrap();
        assert_eq!(group.local_device(), A);
        assert!(group.is_singleton());
        let snapshot = group.snapshot();
        assert_eq!(snapshot.epoch().value(), 0);
        assert_eq!(snapshot.member_count(), 1);
        assert!(snapshot.contains(&group.local_device()));
        assert!(!snapshot.contains(&B));
    }

    #[test]
    fn groups_generate_independent_sessions() {
        let first = Group::new(A).unwrap();
        let second = Group::new(A).unwrap();
        let third = Group::new(B).unwrap();
        let sessions = BTreeSet::from([
            first.snapshot().session_id(),
            second.snapshot().session_id(),
            third.snapshot().session_id(),
        ]);
        assert_eq!(sessions.len(), 3);
    }

    #[test]
    fn snapshot_equality_uses_all_fields_and_ignores_insertion_order() {
        let session = GroupSessionId::from_bytes(A);
        let snapshot =
            MembershipSnapshot::new(session, MembershipEpoch(1), BTreeSet::from([B, A])).unwrap();
        assert_eq!(
            snapshot.members().iter().copied().collect::<Vec<_>>(),
            [A, B]
        );
        let ordered = BTreeSet::from([A, B]);
        assert_eq!(
            snapshot,
            MembershipSnapshot::new(session, MembershipEpoch(1), ordered.clone()).unwrap()
        );
        assert_ne!(
            snapshot,
            MembershipSnapshot::new(
                GroupSessionId::from_bytes(B),
                MembershipEpoch(1),
                ordered.clone()
            )
            .unwrap()
        );
        assert_ne!(
            snapshot,
            MembershipSnapshot::new(session, MembershipEpoch(2), ordered).unwrap()
        );
        assert_ne!(
            snapshot,
            MembershipSnapshot::new(session, MembershipEpoch(1), BTreeSet::from([A, [3; 32]]))
                .unwrap()
        );
    }

    #[test]
    fn invalid_snapshots_are_rejected() {
        let session = GroupSessionId::from_bytes(A);
        for epoch in [MembershipEpoch::INITIAL, MembershipEpoch(1)] {
            assert!(MembershipSnapshot::new(session, epoch, BTreeSet::new()).is_err());
        }
        assert!(MembershipSnapshot::new(session, MembershipEpoch(1), BTreeSet::from([A])).is_err());
        assert!(
            MembershipSnapshot::new(session, MembershipEpoch::INITIAL, BTreeSet::from([A, B]))
                .is_err()
        );
    }
}
