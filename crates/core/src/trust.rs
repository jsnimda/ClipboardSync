use crate::Storage;
use ssh_key::{PublicKey, public::Ed25519PublicKey};
use std::{collections::BTreeMap, fmt, io};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStatus {
    Unknown,
    Trusted,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetPolicy {
    TrustedOnly,
    IncludeRevoked,
}

#[derive(Debug)]
pub enum TrustError {
    Io(io::Error),
    InvalidKey {
        filename: &'static str,
        line: usize,
        source: ssh_key::Error,
    },
    SnapshotUnavailable,
    InvalidMutationKey,
    Revoked,
    NotRevoked,
    RevokedForgetRequiresConsent,
    Persistence {
        filename: &'static str,
        source: io::Error,
    },
    UnsupportedPlatform,
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "trust storage error: {error}"),
            Self::InvalidKey {
                filename,
                line,
                source,
            } => write!(
                f,
                "{filename}:{line}: expected an OpenSSH Ed25519 public key: {source}"
            ),
            Self::SnapshotUnavailable => f.write_str("trust snapshot is unavailable"),
            Self::InvalidMutationKey => {
                f.write_str("expected an OpenSSH Ed25519 key with a safe comment")
            }
            Self::Revoked => f.write_str("revoked keys require explicit restoration"),
            Self::RevokedForgetRequiresConsent => {
                f.write_str("forgetting a revoked key requires IncludeRevoked")
            }
            Self::NotRevoked => f.write_str("only revoked keys can be restored"),
            Self::Persistence { filename, source } => write!(
                f,
                "{filename}: persistence failed, changes may have been applied: {source}"
            ),
            Self::UnsupportedPlatform => {
                f.write_str("secure trust storage is unsupported on this platform")
            }
        }
    }
}

impl std::error::Error for TrustError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidKey { source, .. } => Some(source),
            Self::Persistence { source, .. } => Some(source),
            _ => None,
        }
    }
}

type Keys = BTreeMap<Ed25519PublicKey, PublicKey>;

#[derive(Debug)]
struct TrustSnapshot {
    trusted: Keys,
    revoked: Keys,
}

#[cfg(unix)]
impl TrustSnapshot {
    fn load(storage: &Storage) -> Result<Self, TrustError> {
        Ok(Self {
            trusted: load(storage, "trusted_keys")?,
            revoked: load(storage, "revoked_keys")?,
        })
    }
}

#[derive(Debug)]
pub struct TrustStore {
    storage: Storage,
    snapshot: Option<TrustSnapshot>,
}

impl TrustStore {
    pub fn open(storage: &Storage) -> Result<Self, TrustError> {
        let mut store = Self {
            storage: storage.clone(),
            snapshot: None,
        };
        store.refresh()?;
        Ok(store)
    }

    pub fn refresh(&mut self) -> Result<(), TrustError> {
        self.snapshot = None;
        #[cfg(unix)]
        {
            let (_directory, _lock) = lock(&self.storage, false)?;
            self.snapshot = Some(TrustSnapshot::load(&self.storage)?);
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(TrustError::UnsupportedPlatform)
        }
    }

    pub fn trust(&mut self, key: &PublicKey) -> Result<bool, TrustError> {
        self.mutate(key, Mutation::Trust)
    }

    pub fn revoke(&mut self, key: &PublicKey) -> Result<bool, TrustError> {
        self.mutate(key, Mutation::Revoke)
    }

    pub fn restore(&mut self, key: &PublicKey) -> Result<bool, TrustError> {
        self.mutate(key, Mutation::Restore)
    }

    pub fn forget(&mut self, key: &PublicKey, policy: ForgetPolicy) -> Result<bool, TrustError> {
        self.mutate(key, Mutation::Forget(policy))
    }

    fn mutate(&mut self, key: &PublicKey, action: Mutation) -> Result<bool, TrustError> {
        #[cfg(not(unix))]
        {
            let _ = (key, action);
            Err(TrustError::UnsupportedPlatform)
        }
        #[cfg(unix)]
        {
            self.snapshot = None;
            let (directory, _lock) = lock(&self.storage, true)?;
            let mut snapshot = TrustSnapshot::load(&self.storage)?;
            let Some(&data) = key.key_data().ed25519().filter(|_| entry(key).is_ok()) else {
                self.snapshot = Some(snapshot);
                return Err(TrustError::InvalidMutationKey);
            };
            let TrustSnapshot { trusted, revoked } = &mut snapshot;
            let is_revoked = revoked.contains_key(&data);
            let is_trusted = trusted.contains_key(&data);
            let result = match action {
                Mutation::Trust if is_revoked => Err(TrustError::Revoked),
                Mutation::Restore if !is_revoked => Err(TrustError::NotRevoked),
                Mutation::Trust if is_trusted => Ok(false),
                Mutation::Trust | Mutation::Restore => {
                    if !is_trusted {
                        trusted.insert(data, key.clone());
                        persist(&self.storage, &directory, "trusted_keys", trusted)?;
                    }
                    if revoked.remove(&data).is_some() {
                        persist(&self.storage, &directory, "revoked_keys", revoked)?;
                    }
                    Ok(true)
                }
                Mutation::Forget(ForgetPolicy::TrustedOnly) if is_revoked => {
                    Err(TrustError::RevokedForgetRequiresConsent)
                }
                Mutation::Forget(_) => {
                    // Keep revocation in force until removal from trusted_keys is durable.
                    if trusted.remove(&data).is_some() {
                        persist(&self.storage, &directory, "trusted_keys", trusted)?;
                    }
                    if revoked.remove(&data).is_some() {
                        persist(&self.storage, &directory, "revoked_keys", revoked)?;
                    }
                    Ok(is_trusted || is_revoked)
                }
                Mutation::Revoke => {
                    if !is_revoked {
                        revoked.insert(data, key.clone());
                        persist(&self.storage, &directory, "revoked_keys", revoked)?;
                    }
                    if trusted.remove(&data).is_some() {
                        persist(&self.storage, &directory, "trusted_keys", trusted)?;
                    }
                    Ok(!is_revoked)
                }
            };
            self.snapshot = Some(snapshot);
            result
        }
    }

    fn snapshot(&self) -> Result<&TrustSnapshot, TrustError> {
        self.snapshot
            .as_ref()
            .ok_or(TrustError::SnapshotUnavailable)
    }

    pub fn status(&self, key: &PublicKey) -> Result<TrustStatus, TrustError> {
        let snapshot = self.snapshot()?;
        Ok(match key.key_data().ed25519() {
            Some(data) if snapshot.revoked.contains_key(data) => TrustStatus::Revoked,
            Some(data) if snapshot.trusted.contains_key(data) => TrustStatus::Trusted,
            _ => TrustStatus::Unknown,
        })
    }

    pub fn trusted_keys(&self) -> Result<impl Iterator<Item = &PublicKey>, TrustError> {
        let snapshot = self.snapshot()?;
        Ok(snapshot
            .trusted
            .iter()
            .filter(|(data, _)| !snapshot.revoked.contains_key(*data))
            .map(|(_, key)| key))
    }

    pub fn revoked_keys(&self) -> Result<impl Iterator<Item = &PublicKey>, TrustError> {
        Ok(self.snapshot()?.revoked.values())
    }
}

enum Mutation {
    Trust,
    Revoke,
    Restore,
    Forget(ForgetPolicy),
}

#[cfg(unix)]
const MAX_SIZE: usize = 1024 * 1024;

#[cfg(unix)]
fn entry(key: &PublicKey) -> Result<String, TrustError> {
    if key.key_data().ed25519().is_none() {
        return Err(TrustError::InvalidMutationKey);
    }
    let comment = key
        .comment()
        .as_str()
        .map_err(|_| TrustError::InvalidMutationKey)?;
    if comment.trim() != comment
        || comment
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(TrustError::InvalidMutationKey);
    }
    let line = key
        .to_openssh()
        .map_err(|_| TrustError::InvalidMutationKey)?;
    if PublicKey::from_openssh(&line).map_err(|_| TrustError::InvalidMutationKey)? != *key {
        return Err(TrustError::InvalidMutationKey);
    }
    Ok(line)
}

#[cfg(unix)]
fn persist(
    storage: &Storage,
    directory: &std::fs::File,
    filename: &'static str,
    keys: &Keys,
) -> Result<(), TrustError> {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let failure = |source| TrustError::Persistence { filename, source };
    let mut bytes = Vec::new();
    for key in keys.values() {
        let line = entry(key)?;
        if line.len() >= MAX_SIZE - bytes.len() {
            return Err(failure(io::Error::new(
                io::ErrorKind::InvalidData,
                "trust file exceeds 1 MiB",
            )));
        }
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
    }
    let mut file = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile_in(storage.root())
        .map_err(failure)?;
    file.write_all(&bytes).map_err(failure)?;
    file.as_file().sync_all().map_err(failure)?;
    file.persist(storage.root().join(filename))
        .map_err(|e| failure(e.error))?;
    #[cfg(test)]
    if FAIL_AFTER_REPLACE.replace(false) {
        return Err(failure(io::Error::other("injected directory sync failure")));
    }
    directory.sync_all().map_err(failure)
}

#[cfg(unix)]
fn lock(storage: &Storage, exclusive: bool) -> Result<(std::fs::File, std::fs::File), TrustError> {
    // Path-based lookups can still race replacement of the validated directory.
    let directory = storage.open_validated_root().map_err(TrustError::Io)?;
    let file = open_file(storage, "trust.lock", true)?;
    if exclusive {
        file.lock()
    } else {
        file.lock_shared()
    }
    .map_err(|e| filesystem_error("trust.lock", e))?;
    Ok((directory, file))
}

#[cfg(unix)]
fn filesystem_error(filename: &str, error: io::Error) -> TrustError {
    TrustError::Io(io::Error::new(error.kind(), format!("{filename}: {error}")))
}

#[cfg(unix)]
fn open_file(storage: &Storage, filename: &str, create: bool) -> Result<std::fs::File, TrustError> {
    use std::{
        fs::OpenOptions,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(storage.root().join(filename))
        .map_err(|e| filesystem_error(filename, e))?;
    let metadata = file.metadata().map_err(|e| filesystem_error(filename, e))?;
    if !metadata.is_file() {
        return Err(filesystem_error(
            filename,
            io::Error::new(io::ErrorKind::InvalidData, "expected a regular trust file"),
        ));
    }
    // SAFETY: geteuid has no caller preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err(filesystem_error(
            filename,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe trust file ownership or mode",
            ),
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn load(storage: &Storage, filename: &'static str) -> Result<Keys, TrustError> {
    use std::io::Read;
    let mut keys = Keys::new();
    let file = match open_file(storage, filename, false) {
        Ok(file) => file,
        Err(TrustError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(keys),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take((MAX_SIZE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| filesystem_error(filename, e))?;
    if bytes.len() > MAX_SIZE {
        return Err(filesystem_error(
            filename,
            io::Error::new(io::ErrorKind::InvalidData, "trust file exceeds 1 MiB"),
        ));
    }
    for (index, raw) in bytes.split(|byte| *byte == b'\n').enumerate() {
        let invalid = |source| TrustError::InvalidKey {
            filename,
            line: index + 1,
            source,
        };
        let line = std::str::from_utf8(raw)
            .map_err(|error| invalid(error.into()))?
            .trim();
        if line.is_empty() {
            continue;
        }
        let key = PublicKey::from_openssh(line).map_err(invalid)?;
        let data = key
            .key_data()
            .ed25519()
            .ok_or_else(|| invalid(ssh_key::Error::AlgorithmUnknown))?;
        entry(&key).map_err(|_| invalid(ssh_key::Error::FormatEncoding))?;
        keys.entry(*data).or_insert(key);
    }
    Ok(keys)
}

#[cfg(all(test, unix))]
std::thread_local! {
    static FAIL_AFTER_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use tempfile::TempDir;

    fn setup() -> (TempDir, Storage) {
        let temp = tempfile::tempdir().unwrap();
        let storage = Storage::open(temp.path().join("data")).unwrap();
        (temp, storage)
    }

    fn write(storage: &Storage, name: &str, bytes: impl AsRef<[u8]>) {
        let path = storage.root().join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn key(id: u8) -> PublicKey {
        PublicKey::new(Ed25519PublicKey([id; 32]).into(), "")
    }

    #[test]
    fn missing_and_empty() {
        let (_temp, storage) = setup();
        for empty in [false, true] {
            if empty {
                write(&storage, "trusted_keys", "");
                write(&storage, "revoked_keys", "");
            }
            let store = TrustStore::open(&storage).unwrap();
            assert_eq!(store.status(&key(1)).unwrap(), TrustStatus::Unknown);
            assert_eq!(store.trusted_keys().unwrap().count(), 0);
            assert_eq!(store.revoked_keys().unwrap().count(), 0);
            assert_eq!(
                fs::read_dir(storage.root()).unwrap().count(),
                if empty { 3 } else { 1 }
            );
        }
    }

    #[test]
    fn effective_keys_and_first_comments() {
        let (_temp, storage) = setup();
        let a = key(1).to_openssh().unwrap();
        let b = key(2).to_openssh().unwrap();
        let c = key(3).to_openssh().unwrap();
        let trusted = format!(" \r\n{a} first device\r\n{a} second\r\n{b}\r\n");
        let revoked = format!("{b} retired\n\n{c}\n{b} duplicate");
        write(&storage, "trusted_keys", &trusted);
        write(&storage, "revoked_keys", &revoked);
        let store = TrustStore::open(&storage).unwrap();
        assert_eq!(store.status(&key(1)).unwrap(), TrustStatus::Trusted);
        assert_eq!(store.status(&key(2)).unwrap(), TrustStatus::Revoked);
        assert_eq!(store.status(&key(3)).unwrap(), TrustStatus::Revoked);
        assert_eq!(store.status(&key(4)).unwrap(), TrustStatus::Unknown);
        let mut first = key(1);
        first.set_comment("first device");
        let mut retired = key(2);
        retired.set_comment("retired");
        assert_eq!(store.trusted_keys().unwrap().collect::<Vec<_>>(), [&first]);
        assert_eq!(
            store.revoked_keys().unwrap().collect::<Vec<_>>(),
            [&retired, &key(3)]
        );
        assert_eq!(
            fs::read(storage.root().join("trusted_keys")).unwrap(),
            trusted.as_bytes()
        );
        assert_eq!(
            fs::read(storage.root().join("revoked_keys")).unwrap(),
            revoked.as_bytes()
        );
    }

    fn other_key() -> PublicKey {
        let algorithm = ssh_key::Algorithm::new("test@example.org").unwrap();
        let data = ssh_key::public::OpaquePublicKey::new(vec![1, 2, 3], algorithm);
        PublicKey::new(ssh_key::public::KeyData::Other(data), "")
    }

    #[test]
    fn invalid_entries_report_location() {
        let (_temp, storage) = setup();
        let valid = key(1).to_openssh().unwrap();
        for entry in [
            "bad".to_owned(),
            other_key().to_openssh().unwrap(),
            format!("no-pty {valid}"),
        ] {
            write(&storage, "revoked_keys", format!("{valid}\n\n{entry}"));
            assert!(
                TrustStore::open(&storage)
                    .unwrap_err()
                    .to_string()
                    .contains("revoked_keys:3")
            );
        }
    }

    #[test]
    fn rejects_unsafe_files() {
        for name in ["trusted_keys", "trust.lock"] {
            rejects_unsafe_file(name);
        }
    }

    fn rejects_unsafe_file(filename: &str) {
        let (_temp, storage) = setup();
        let path = storage.root().join(filename);
        write(&storage, filename, vec![b' '; MAX_SIZE + 1]);
        if filename == "trusted_keys" {
            assert!(TrustStore::open(&storage).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            matches!(TrustStore::open(&storage), Err(TrustError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        fs::remove_file(&path).unwrap();
        write(&storage, "target", "");
        symlink(storage.root().join("target"), &path).unwrap();
        assert!(TrustStore::open(&storage).is_err());
        fs::remove_file(&path).unwrap();
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: name is a live, null-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(TrustStore::open(&storage).is_err());
    }

    fn assert_unavailable(store: &TrustStore) {
        assert!(matches!(
            store.status(&key(1)),
            Err(TrustError::SnapshotUnavailable)
        ));
        assert!(matches!(
            store.trusted_keys(),
            Err(TrustError::SnapshotUnavailable)
        ));
        assert!(matches!(
            store.revoked_keys(),
            Err(TrustError::SnapshotUnavailable)
        ));
    }

    #[test]
    fn refresh_invalidates_on_failure_and_recovers_from_disk() {
        let (_temp, storage) = setup();
        let mut reader = TrustStore::open(&storage).unwrap();
        let mut writer = TrustStore::open(&storage).unwrap();
        writer.revoke(&key(1)).unwrap();
        reader.refresh().unwrap();
        assert_eq!(reader.status(&key(1)).unwrap(), TrustStatus::Revoked);
        write(&storage, "revoked_keys", "bad");
        assert!(matches!(
            reader.refresh(),
            Err(TrustError::InvalidKey { .. })
        ));
        assert_unavailable(&reader);
        write(&storage, "revoked_keys", key(1).to_openssh().unwrap());
        reader.refresh().unwrap();
        assert_eq!(reader.status(&key(1)).unwrap(), TrustStatus::Revoked);
        writer.restore(&key(1)).unwrap();
        reader.refresh().unwrap();
        assert_eq!(reader.status(&key(1)).unwrap(), TrustStatus::Trusted);
    }

    #[test]
    fn transitions_and_refresh() {
        let (_temp, storage) = setup();
        let mut a = TrustStore::open(&storage).unwrap();
        let mut b = TrustStore::open(&storage).unwrap();
        let mut named = key(1);
        named.set_comment("first device");
        assert!(matches!(a.restore(&named), Err(TrustError::NotRevoked)));
        assert!(a.trust(&named).unwrap());
        assert!(!b.trust(&key(1)).unwrap());
        assert_eq!(b.trusted_keys().unwrap().next(), Some(&named));
        assert!(matches!(b.restore(&named), Err(TrustError::NotRevoked)));
        assert!(b.revoke(&key(1)).unwrap());
        assert!(!a.revoke(&named).unwrap());
        assert_eq!(a.status(&named).unwrap(), TrustStatus::Revoked);
        assert!(matches!(a.trust(&named), Err(TrustError::Revoked)));
        assert_eq!(a.status(&named).unwrap(), TrustStatus::Revoked);
        assert!(a.restore(&named).unwrap());
        assert!(b.revoke(&key(2)).unwrap());
        let reopened = TrustStore::open(&storage).unwrap();
        assert_eq!(reopened.status(&named).unwrap(), TrustStatus::Trusted);
        assert_eq!(reopened.status(&key(2)).unwrap(), TrustStatus::Revoked);
        for name in ["trust.lock", "trusted_keys", "revoked_keys"] {
            assert_eq!(
                fs::metadata(storage.root().join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn rejects_invalid_mutations_and_releases_lock() {
        let (_temp, storage) = setup();
        let mut store = TrustStore::open(&storage).unwrap();
        let mut unsafe_key = key(1);
        for comment in ["a\nb", "a\rb", "a\0b", "trailing "] {
            unsafe_key.set_comment(comment);
            assert!(matches!(
                store.trust(&unsafe_key),
                Err(TrustError::InvalidMutationKey)
            ));
        }
        assert!(matches!(
            store.revoke(&other_key()),
            Err(TrustError::InvalidMutationKey)
        ));
        assert!(store.trust(&key(1)).unwrap());
        for invalid in [&unsafe_key, &other_key()] {
            assert!(matches!(
                store.forget(invalid, ForgetPolicy::IncludeRevoked),
                Err(TrustError::InvalidMutationKey)
            ));
        }
        assert!(matches!(
            store.trust(&unsafe_key),
            Err(TrustError::InvalidMutationKey)
        ));
        assert_eq!(store.status(&key(1)).unwrap(), TrustStatus::Trusted);
        write(&storage, "revoked_keys", "bad");
        assert!(store.revoke(&key(1)).is_err());
        assert_unavailable(&store);
        assert_eq!(
            fs::read(storage.root().join("revoked_keys")).unwrap(),
            b"bad"
        );
        write(&storage, "revoked_keys", "");
        assert!(store.revoke(&key(1)).unwrap());
    }

    #[test]
    fn concurrent_mutations_are_ordered_and_preserve_revocation() {
        let (_temp, storage) = setup();
        let barrier = std::sync::Barrier::new(10);
        std::thread::scope(|scope| {
            for id in 0..10 {
                let mut store = TrustStore::open(&storage).unwrap();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    match id {
                        0 => {
                            store.revoke(&key(0)).unwrap();
                        }
                        1 => assert!(matches!(
                            store.trust(&key(0)),
                            Ok(true) | Err(TrustError::Revoked)
                        )),
                        _ => assert!(store.trust(&key(id)).unwrap()),
                    }
                });
            }
        });
        let expected: String = (2..10)
            .map(|id| format!("{}\n", key(id).to_openssh().unwrap()))
            .collect();
        assert_eq!(
            fs::read_to_string(storage.root().join("trusted_keys")).unwrap(),
            expected
        );
        assert_eq!(
            TrustStore::open(&storage).unwrap().status(&key(0)).unwrap(),
            TrustStatus::Revoked
        );
    }

    #[test]
    fn forget_unknown_and_trusted_with_each_policy() {
        for policy in [ForgetPolicy::TrustedOnly, ForgetPolicy::IncludeRevoked] {
            let (_temp, storage) = setup();
            let mut store = TrustStore::open(&storage).unwrap();
            let peer = key(1);
            assert!(!store.forget(&peer, policy).unwrap());
            assert!(!storage.root().join("trusted_keys").exists());
            assert!(!storage.root().join("revoked_keys").exists());

            assert!(store.trust(&peer).unwrap());
            let mut renamed = peer.clone();
            renamed.set_comment("renamed");
            assert!(store.forget(&renamed, policy).unwrap());
            assert_eq!(store.status(&peer).unwrap(), TrustStatus::Unknown);
            let mut reopened = TrustStore::open(&storage).unwrap();
            assert_eq!(reopened.status(&peer).unwrap(), TrustStatus::Unknown);
            assert!(!reopened.forget(&peer, policy).unwrap());
            assert!(reopened.trust(&peer).unwrap());
        }
    }

    #[test]
    fn forget_uses_current_revocation_and_preserves_other_peers() {
        let (_temp, storage) = setup();
        let mut store = TrustStore::open(&storage).unwrap();
        let peer = key(1);
        store.trust(&peer).unwrap();
        let mut other = TrustStore::open(&storage).unwrap();
        other.revoke(&peer).unwrap();
        other.trust(&key(2)).unwrap();
        other.revoke(&key(3)).unwrap();
        assert!(matches!(
            store.forget(&peer, ForgetPolicy::TrustedOnly),
            Err(TrustError::RevokedForgetRequiresConsent)
        ));
        assert_eq!(store.status(&peer).unwrap(), TrustStatus::Revoked);
        assert!(store.forget(&peer, ForgetPolicy::IncludeRevoked).unwrap());
        let reopened = TrustStore::open(&storage).unwrap();
        assert_eq!(reopened.status(&peer).unwrap(), TrustStatus::Unknown);
        assert_eq!(reopened.status(&key(2)).unwrap(), TrustStatus::Trusted);
        assert_eq!(reopened.status(&key(3)).unwrap(), TrustStatus::Revoked);
    }

    #[test]
    fn forget_overlap_requires_explicit_policy() {
        let (_temp, storage) = setup();
        let peer = key(1);
        let line = peer.to_openssh().unwrap();
        for name in ["trusted_keys", "revoked_keys"] {
            write(&storage, name, &line);
        }
        let mut store = TrustStore::open(&storage).unwrap();
        assert!(matches!(
            store.forget(&peer, ForgetPolicy::TrustedOnly),
            Err(TrustError::RevokedForgetRequiresConsent)
        ));
        assert_eq!(store.status(&peer).unwrap(), TrustStatus::Revoked);
        for name in ["trusted_keys", "revoked_keys"] {
            assert_eq!(fs::read_to_string(storage.root().join(name)).unwrap(), line);
        }
        assert!(store.forget(&peer, ForgetPolicy::IncludeRevoked).unwrap());
        assert_eq!(
            TrustStore::open(&storage).unwrap().status(&peer).unwrap(),
            TrustStatus::Unknown
        );
    }

    #[test]
    fn interrupted_forget_preserves_revocation() {
        let (_temp, storage) = setup();
        let peer = key(1);
        let mut store = TrustStore::open(&storage).unwrap();
        store.revoke(&peer).unwrap();
        write(&storage, "trusted_keys", peer.to_openssh().unwrap());
        FAIL_AFTER_REPLACE.set(true);
        assert!(matches!(
            store.forget(&peer, ForgetPolicy::IncludeRevoked),
            Err(TrustError::Persistence {
                filename: "trusted_keys",
                ..
            })
        ));
        assert_unavailable(&store);
        assert!(
            fs::read(storage.root().join("trusted_keys"))
                .unwrap()
                .is_empty()
        );
        store.refresh().unwrap();
        assert_eq!(store.status(&peer).unwrap(), TrustStatus::Revoked);
        assert!(store.forget(&peer, ForgetPolicy::IncludeRevoked).unwrap());
    }

    #[test]
    fn partial_revoke_fails_closed_and_overlap_can_be_restored() {
        let (_temp, storage) = setup();
        let mut store = TrustStore::open(&storage).unwrap();
        let mut large = key(2);
        let prefix = large.to_openssh().unwrap().len();
        large.set_comment("x".repeat(MAX_SIZE - prefix - 2));
        assert!(store.trust(&large).unwrap());
        assert!(store.trust(&key(1)).is_err());
        assert_unavailable(&store);
        let mut overlap = key(1);
        overlap.set_comment("original");
        write(&storage, "trusted_keys", overlap.to_openssh().unwrap());
        let mut store = TrustStore::open(&storage).unwrap();
        // A full revoked file blocks the first write, leaving the trusted file intact.
        write(
            &storage,
            "revoked_keys",
            format!("{}\n", large.to_openssh().unwrap()),
        );
        assert!(store.revoke(&key(1)).is_err());
        assert_unavailable(&store);
        assert_eq!(
            TrustStore::open(&storage).unwrap().status(&key(1)).unwrap(),
            TrustStatus::Trusted
        );
        write(&storage, "revoked_keys", "");
        assert!(!store.trust(&key(1)).unwrap());
        FAIL_AFTER_REPLACE.set(true);
        assert!(matches!(
            store.revoke(&key(1)),
            Err(TrustError::Persistence {
                filename: "revoked_keys",
                ..
            })
        ));
        assert_unavailable(&store);
        assert_eq!(
            TrustStore::open(&storage).unwrap().status(&key(1)).unwrap(),
            TrustStatus::Revoked
        );
        store.refresh().unwrap();
        assert_eq!(store.status(&key(1)).unwrap(), TrustStatus::Revoked);
        assert_eq!(store.trusted_keys().unwrap().count(), 0);
        assert!(store.restore(&key(1)).unwrap());
        assert_eq!(store.trusted_keys().unwrap().next(), Some(&overlap));
        assert_eq!(store.revoked_keys().unwrap().count(), 0);
    }
}
