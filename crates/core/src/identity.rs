use crate::Storage;
use ssh_key::{Fingerprint, HashAlg, PrivateKey, PublicKey};
use std::{fmt, io};

pub struct Identity(PrivateKey);

#[derive(Debug)]
pub enum IdentityError {
    Io(io::Error),
    Key(ssh_key::Error),
    InvalidPrivateKey,
    MissingPrivateKey,
    UnsupportedPlatform,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Io(e) => return write!(f, "identity filesystem error: {e}"),
            Self::Key(_) => "OpenSSH identity error",
            Self::InvalidPrivateKey => "expected an unencrypted Ed25519 private key",
            Self::MissingPrivateKey => "public identity exists without its private key",
            Self::UnsupportedPlatform => "secure identity storage is unsupported on this platform",
        })
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Key(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for IdentityError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ssh_key::Error> for IdentityError {
    fn from(e: ssh_key::Error) -> Self {
        Self::Key(e)
    }
}

impl Identity {
    pub(crate) fn ed25519(&self) -> Result<&ssh_key::private::Ed25519Keypair, IdentityError> {
        self.0
            .key_data()
            .ed25519()
            .ok_or(IdentityError::InvalidPrivateKey)
    }

    pub fn load_or_create(storage: &Storage) -> Result<Self, IdentityError> {
        #[cfg(unix)]
        return unix::load(storage);
        #[cfg(not(unix))]
        {
            let _ = storage;
            Err(IdentityError::UnsupportedPlatform)
        }
    }

    pub(crate) fn validate_existing(storage: &Storage, local: [u8; 32]) -> io::Result<()> {
        #[cfg(unix)]
        {
            let _directory = storage.open_validated_root()?;
            let identity = unix::existing(storage).map_err(io::Error::other)?;
            if identity.ed25519().map_err(io::Error::other)?.public.0 != local {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "storage identity mismatch",
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (storage, local);
            Err(io::Error::other(IdentityError::UnsupportedPlatform))
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        self.0.public_key()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.public_key().fingerprint(HashAlg::Sha256)
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use ssh_key::{LineEnding, private::Ed25519Keypair};
    use std::{
        fs::{File, OpenOptions, Permissions},
        io::{ErrorKind, Read, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        path::Path,
    };
    use zeroize::Zeroizing;

    fn open(path: &Path) -> io::Result<Option<File>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "identity requires regular files",
            ));
        }
        Ok(Some(file))
    }

    const MAX_KEY_SIZE: usize = 64 * 1024;

    fn read_key(file: File) -> io::Result<Zeroizing<Vec<u8>>> {
        // Reserve the full bound to avoid reallocating private key bytes.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_SIZE + 1));
        file.take((MAX_KEY_SIZE + 1) as u64)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn read_private(file: File) -> Result<Identity, IdentityError> {
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no caller preconditions.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7177 != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "unsafe private identity ownership or mode",
            )
            .into());
        }
        let bytes = read_key(file)?;
        if bytes.len() > MAX_KEY_SIZE {
            return Err(
                io::Error::new(ErrorKind::InvalidData, "private identity exceeds 64 KiB").into(),
            );
        }
        let key = PrivateKey::from_openssh(&*bytes)?;
        let pair = key
            .key_data()
            .ed25519()
            .ok_or(IdentityError::InvalidPrivateKey)?;
        if key.is_encrypted()
            || Ed25519Keypair::from_seed(pair.private.as_ref()).public != pair.public
        {
            return Err(IdentityError::InvalidPrivateKey);
        }
        Ok(Identity(key))
    }

    fn staged(path: &Path, mode: u32, data: &[u8]) -> io::Result<tempfile::NamedTempFile> {
        let mut file = tempfile::Builder::new()
            .permissions(Permissions::from_mode(mode))
            .tempfile_in(path)?;
        file.write_all(data)?;
        file.as_file().sync_all()?;
        Ok(file)
    }

    pub(super) fn existing(storage: &Storage) -> Result<Identity, IdentityError> {
        let file =
            open(&storage.root().join("identity"))?.ok_or(IdentityError::MissingPrivateKey)?;
        read_private(file)
    }

    pub(super) fn load(storage: &Storage) -> Result<Identity, IdentityError> {
        let root = storage.root();
        let directory = storage.open_validated_root()?;
        let private = root.join("identity");
        let public = root.join("identity.pub");
        let existing = open(&private)?;
        let mut companion = open(&public)?;
        let identity = match existing {
            Some(file) => read_private(file)?,
            // A concurrent initializer may have published both since our first lookup.
            None if companion.is_some() => {
                read_private(open(&private)?.ok_or(IdentityError::MissingPrivateKey)?)?
            }
            None => {
                let mut seed = Zeroizing::new([0u8; 32]);
                ssh_key::getrandom::fill(&mut *seed).map_err(io::Error::other)?;
                let key = PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "")?;
                let encoded = key.to_openssh(LineEnding::LF)?;
                let temp = staged(root, 0o600, encoded.as_bytes())?;
                match temp.persist_noclobber(&private) {
                    Ok(_) => Identity(key),
                    Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                        companion = open(&public)?;
                        read_private(open(&private)?.ok_or(IdentityError::MissingPrivateKey)?)?
                    }
                    Err(e) => return Err(e.error.into()),
                }
            }
        };
        directory.sync_all()?;
        if let Some(file) = companion {
            let bytes = read_key(file)?;
            if bytes.len() <= MAX_KEY_SIZE
                && std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| PublicKey::from_openssh(s).ok())
                    .is_some_and(|key| key.key_data() == identity.public_key().key_data())
            {
                return Ok(identity);
            }
        }
        let encoded = identity.public_key().to_openssh()?;
        staged(root, 0o644, encoded.as_bytes())?
            .persist(public)
            .map_err(|e| e.error)?;
        directory.sync_all()?;
        Ok(identity)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use zeroize::Zeroizing;

    fn test_dir() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        temp
    }

    #[test]
    fn persistence_and_repair() {
        let temp = test_dir();
        let storage = Storage::open(temp.path()).unwrap();
        let private = temp.path().join("identity");
        let public = temp.path().join("identity.pub");
        let first = Identity::load_or_create(&storage).unwrap();
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mode = fs::metadata(&public).unwrap().permissions().mode();
        assert_eq!(mode & 0o133, 0);
        let expected = first.public_key().to_openssh().unwrap();
        assert_eq!(fs::read_to_string(&public).unwrap(), expected);
        let again = Identity::load_or_create(&storage).unwrap();
        assert_eq!(first.public_key(), again.public_key());
        assert_eq!(first.fingerprint(), again.fingerprint());
        let other =
            Identity::load_or_create(&Storage::open(temp.path().join("other")).unwrap()).unwrap();
        assert_ne!(first.fingerprint(), other.fingerprint());
        fs::remove_file(&public).unwrap();
        Identity::load_or_create(&storage).unwrap();
        assert_eq!(fs::read_to_string(&public).unwrap(), expected);
        for invalid in [
            "broken".to_owned(),
            other.public_key().to_openssh().unwrap(),
        ] {
            fs::write(&public, invalid).unwrap();
            Identity::load_or_create(&storage).unwrap();
            assert_eq!(fs::read_to_string(&public).unwrap(), expected);
        }
        fs::remove_file(&private).unwrap();
        assert!(matches!(
            Identity::load_or_create(&storage),
            Err(IdentityError::MissingPrivateKey)
        ));
        assert!(!private.exists());
    }

    #[test]
    fn rejects_invalid_private_files() {
        use ssh_key::{
            LineEnding,
            private::{KeypairData, OpaqueKeypair},
            public::OpaquePublicKey,
        };
        let temp = test_dir();
        let storage = Storage::open(temp.path()).unwrap();
        let path = temp.path().join("identity");
        Identity::load_or_create(&storage).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Identity::load_or_create(&storage).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "broken").unwrap();
        assert!(Identity::load_or_create(&storage).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
        let public = OpaquePublicKey::new(vec![1], "test@example.org".parse().unwrap());
        let key =
            PrivateKey::new(KeypairData::Other(OpaqueKeypair::new(vec![2], public)), "").unwrap();
        fs::write(&path, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
        assert!(Identity::load_or_create(&storage).is_err());
    }

    #[test]
    fn rejects_links_and_directories() {
        for name in ["identity", "identity.pub"] {
            let temp = tempfile::tempdir().unwrap();
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let storage = Storage::open(temp.path()).unwrap();
            Identity::load_or_create(&storage).unwrap();
            let path = temp.path().join(name);
            let target = temp.path().join("target");
            fs::rename(&path, &target).unwrap();
            symlink(&target, &path).unwrap();
            assert!(Identity::load_or_create(&storage).is_err());
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            assert!(Identity::load_or_create(&storage).is_err());
        }
    }

    #[test]
    fn oversized_keys() {
        let temp = test_dir();
        let storage = Storage::open(temp.path()).unwrap();
        let identity = Identity::load_or_create(&storage).unwrap();
        let public = temp.path().join("identity.pub");
        let expected = identity.public_key().to_openssh().unwrap();
        let mut oversized = expected.clone();
        oversized.extend(std::iter::repeat_n(' ', 65537 - expected.len()));
        fs::write(&public, &oversized).unwrap();
        Identity::load_or_create(&storage).unwrap();
        assert_eq!(fs::read_to_string(&public).unwrap(), expected);

        let private = temp.path().join("identity");
        let mut bytes = Zeroizing::new(fs::read(&private).unwrap());
        bytes.resize(65537, b' ');
        fs::write(&private, &*bytes).unwrap();
        let Err(error) = Identity::load_or_create(&storage) else {
            panic!("accepted oversized private key")
        };
        assert!(error.to_string().contains("64 KiB"));
        assert!(fs::read(&private).unwrap() == *bytes);
    }

    #[test]
    fn preserves_public_comment() {
        let temp = test_dir();
        let storage = Storage::open(temp.path()).unwrap();
        let identity = Identity::load_or_create(&storage).unwrap();
        let path = temp.path().join("identity.pub");
        let original = format!(
            "{} workstation\n",
            identity.public_key().to_openssh().unwrap().trim_end()
        );
        fs::write(&path, &original).unwrap();
        Identity::load_or_create(&storage).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), original);
    }

    #[test]
    fn revalidates_storage_root() {
        let temp = test_dir();
        let root = temp.path().join("data");
        let storage = Storage::open(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            matches!(Identity::load_or_create(&storage), Err(IdentityError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(!root.join("identity").exists());
        fs::remove_dir(&root).unwrap();
        symlink(temp.path(), &root).unwrap();
        assert!(Identity::load_or_create(&storage).is_err());
        assert!(!temp.path().join("identity").exists());
    }

    #[test]
    fn rejects_inconsistent_ed25519_key() {
        use ssh_key::{LineEnding, private::Ed25519Keypair};
        let temp = test_dir();
        let storage = Storage::open(temp.path()).unwrap();
        let mut pair = Ed25519Keypair::from_seed(&[1; 32]);
        pair.public = Ed25519Keypair::from_seed(&[2; 32]).public;
        let key = PrivateKey::new(pair.into(), "").unwrap();
        let encoded = key.to_openssh(LineEnding::LF).unwrap();
        let path = temp.path().join("identity");
        fs::write(&path, encoded.as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Identity::load_or_create(&storage).is_err());
    }

    #[test]
    fn concurrent_initialization() {
        let temp = test_dir();
        let storage = Storage::open(temp.path()).unwrap();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let callers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        Identity::load_or_create(&storage).unwrap().fingerprint()
                    })
                })
                .collect();
            let results: Vec<_> = callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .collect();
            let persisted = Identity::load_or_create(&storage).unwrap().fingerprint();
            for fingerprint in results {
                assert_eq!(fingerprint, persisted);
            }
        });
    }
}
