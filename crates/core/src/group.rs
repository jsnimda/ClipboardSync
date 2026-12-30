use std::{collections::BTreeSet, fmt, io};

pub const MAX_GROUP_MEMBERS: usize = 64;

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
    /// Validates structure only. A valid snapshot establishes neither authenticated
    /// membership nor admission authorization.
    pub(crate) fn new(
        session_id: GroupSessionId,
        epoch: MembershipEpoch,
        members: BTreeSet<DeviceId>,
    ) -> io::Result<Self> {
        if members.is_empty()
            || members.len() > MAX_GROUP_MEMBERS
            || (members.len() == 1) != (epoch == MembershipEpoch::INITIAL)
        {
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

#[derive(Debug, PartialEq, Eq)]
pub enum JoinPlan {
    AlreadySameGroup,
    Proposed(MembershipSnapshot),
}

#[derive(Debug, PartialEq, Eq)]
pub enum MembershipError {
    InconsistentSession,
    OverlappingMembership,
    UnsupportedMerge,
    GroupFull,
    EpochOverflow,
    InvalidProposal,
}

impl fmt::Display for MembershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InconsistentSession => "snapshots disagree for the same session",
            Self::OverlappingMembership => "distinct sessions share members",
            Self::UnsupportedMerge => "merging multi-member groups is unsupported",
            Self::GroupFull => "group is full",
            Self::EpochOverflow => "membership epoch overflow",
            Self::InvalidProposal => "invalid proposed membership",
        })
    }
}

impl std::error::Error for MembershipError {}

/// Checks structural eligibility only. A proposal requires separate admission
/// authorization and grants no synchronization permissions.
pub fn plan_join(
    first: &MembershipSnapshot,
    second: &MembershipSnapshot,
) -> Result<JoinPlan, MembershipError> {
    if first == second {
        return Ok(JoinPlan::AlreadySameGroup);
    }
    if first.session_id == second.session_id {
        return Err(MembershipError::InconsistentSession);
    }
    if !first.members.is_disjoint(&second.members) {
        return Err(MembershipError::OverlappingMembership);
    }

    let (session, epoch) = match (first.member_count(), second.member_count()) {
        (1, 1) => (
            first.session_id.min(second.session_id),
            MembershipEpoch::INITIAL,
        ),
        (1, _) => (second.session_id, second.epoch),
        (_, 1) => (first.session_id, first.epoch),
        _ => return Err(MembershipError::UnsupportedMerge),
    };
    if first.member_count() + second.member_count() > MAX_GROUP_MEMBERS {
        return Err(MembershipError::GroupFull);
    }
    let next_epoch = epoch
        .value()
        .checked_add(1)
        .ok_or(MembershipError::EpochOverflow)?;
    let members = first.members.union(&second.members).copied().collect();
    MembershipSnapshot::new(session, MembershipEpoch(next_epoch), members)
        .map(JoinPlan::Proposed)
        .map_err(|_| MembershipError::InvalidProposal)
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

    const C: DeviceId = [3; 32];
    const D: DeviceId = [4; 32];

    fn snapshot(session: u8, epoch: u64, members: &[DeviceId]) -> MembershipSnapshot {
        MembershipSnapshot::new(
            GroupSessionId::from_bytes([session; 32]),
            MembershipEpoch(epoch),
            members.iter().copied().collect(),
        )
        .unwrap()
    }

    fn check_join(
        first: &MembershipSnapshot,
        second: &MembershipSnapshot,
        expected: Result<JoinPlan, MembershipError>,
    ) {
        let original = (first.clone(), second.clone());
        assert_eq!(plan_join(first, second), expected);
        assert_eq!(plan_join(second, first), expected);
        assert_eq!((first, second), (&original.0, &original.1));
    }

    #[test]
    fn snapshot_enforces_member_limit() {
        let session = GroupSessionId::from_bytes(A);
        let mut members: BTreeSet<_> = (0..MAX_GROUP_MEMBERS).map(|id| [id as u8; 32]).collect();
        let full = MembershipSnapshot::new(session, MembershipEpoch(1), members.clone()).unwrap();
        assert_eq!(full.member_count(), MAX_GROUP_MEMBERS);
        members.insert([MAX_GROUP_MEMBERS as u8; 32]);
        let error = MembershipSnapshot::new(session, MembershipEpoch(1), members).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn joins_at_capacity_boundary() {
        let members: Vec<_> = (0..MAX_GROUP_MEMBERS).map(|id| [id as u8; 32]).collect();
        let (last, rest) = members.split_last().unwrap();
        let full = snapshot(1, 8, &members);
        check_join(
            &snapshot(1, 7, rest),
            &snapshot(2, 0, &[*last]),
            Ok(JoinPlan::Proposed(full.clone())),
        );
        check_join(&full, &full.clone(), Ok(JoinPlan::AlreadySameGroup));
        let candidate = snapshot(2, 0, &[[MAX_GROUP_MEMBERS as u8; 32]]);
        check_join(&full, &candidate, Err(MembershipError::GroupFull));
        check_join(
            &snapshot(1, u64::MAX, &members),
            &candidate,
            Err(MembershipError::GroupFull),
        );
    }

    #[test]
    fn structural_errors_precede_capacity() {
        let members: Vec<_> = (0..MAX_GROUP_MEMBERS).map(|id| [id as u8; 32]).collect();
        let full = snapshot(1, u64::MAX, &members);
        check_join(
            &full,
            &snapshot(1, 0, &[A]),
            Err(MembershipError::InconsistentSession),
        );
        check_join(
            &full,
            &snapshot(2, 0, &[A]),
            Err(MembershipError::OverlappingMembership),
        );
        check_join(
            &full,
            &snapshot(2, 1, &[[254; 32], [255; 32]]),
            Err(MembershipError::UnsupportedMerge),
        );
    }

    #[test]
    fn singletons_choose_smaller_session_at_epoch_one() {
        check_join(
            &snapshot(9, 0, &[A]),
            &snapshot(2, 0, &[B]),
            Ok(JoinPlan::Proposed(snapshot(2, 1, &[A, B]))),
        );
    }

    #[test]
    fn candidate_preserves_group_session_and_advances_epoch() {
        let group = Group {
            local_device: C,
            snapshot: snapshot(9, 7, &[C, A]),
        };
        let candidate = snapshot(2, 0, &[B]);
        let expected = snapshot(9, 8, &[A, B, C]);
        check_join(
            group.snapshot(),
            &candidate,
            Ok(JoinPlan::Proposed(expected)),
        );
        let JoinPlan::Proposed(proposal) = plan_join(group.snapshot(), &candidate).unwrap() else {
            panic!("expected proposal");
        };
        assert_eq!(
            proposal.members().iter().copied().collect::<Vec<_>>(),
            [A, B, C]
        );
        assert_eq!(group.local_device(), C);
        assert_eq!(group.snapshot(), &snapshot(9, 7, &[A, C]));
    }

    #[test]
    fn identical_snapshots_need_no_transition() {
        for state in [snapshot(1, 0, &[A]), snapshot(2, u64::MAX, &[A, B])] {
            check_join(&state, &state.clone(), Ok(JoinPlan::AlreadySameGroup));
        }
    }

    #[test]
    fn same_session_disagreement_is_rejected() {
        let state = snapshot(1, 1, &[A, B]);
        for other in [
            snapshot(1, 2, &[A, B]),
            snapshot(1, 1, &[A, C]),
            snapshot(1, 0, &[D]),
        ] {
            check_join(&state, &other, Err(MembershipError::InconsistentSession));
        }
    }

    #[test]
    fn overlap_takes_precedence_over_merge_and_overflow() {
        let state = snapshot(1, u64::MAX, &[A, B]);
        for other in [snapshot(2, 0, &[A]), snapshot(2, 1, &[B, C])] {
            check_join(&state, &other, Err(MembershipError::OverlappingMembership));
        }
    }

    #[test]
    fn disjoint_groups_cannot_merge() {
        check_join(
            &snapshot(1, 1, &[A, B]),
            &snapshot(2, 1, &[C, D]),
            Err(MembershipError::UnsupportedMerge),
        );
    }

    #[test]
    fn exhausted_epoch_rejects_candidate() {
        check_join(
            &snapshot(1, u64::MAX, &[A, B]),
            &snapshot(2, 0, &[C]),
            Err(MembershipError::EpochOverflow),
        );
    }
}
