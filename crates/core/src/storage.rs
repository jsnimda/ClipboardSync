use directories::ProjectDirs;
use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Storage {
    root: PathBuf,
}

impl Storage {
    pub fn open_default() -> io::Result<Self> {
        let dirs = ProjectDirs::from("", "", "ClipboardSync").ok_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                "cannot resolve ClipboardSync data directory",
            )
        })?;
        Self::open(dirs.data_local_dir())
    }

    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let input = root.as_ref();
        if input.as_os_str().is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "empty storage path",
            ));
        }
        // Strip trailing separators and dots so metadata checks the final link itself.
        let root: PathBuf = std::path::absolute(input)?.components().collect();
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&root) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        let metadata = fs::symlink_metadata(&root)?;
        Self::validate_root(&metadata)?;
        Ok(Self { root })
    }

    pub(crate) fn validate_root(metadata: &fs::Metadata) -> io::Result<()> {
        if !metadata.is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "storage root must be a directory, not a file or symbolic link",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid takes no arguments and has no caller preconditions.
            let uid = unsafe { libc::geteuid() };
            if metadata.uid() != uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "storage root must be owned by the effective user",
                ));
            }
            if metadata.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "storage root must deny group and other access",
                ));
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn open_validated_root(&self) -> io::Result<fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        let directory = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.root)?;
        Self::validate_root(&directory.metadata()?)?;
        Ok(directory)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_input() {
        assert_eq!(
            Storage::open("").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn stores_normalized_root() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("parent//./data/./");
        let storage = Storage::open(input)?;
        assert_eq!(
            storage.root().as_os_str(),
            temp.path().join("parent/data").as_os_str()
        );
        Ok(())
    }

    #[test]
    fn resolves_relative_root() -> io::Result<()> {
        let cwd = std::env::current_dir()?;
        let temp = tempfile::tempdir_in(&cwd)?;
        let relative = temp.path().strip_prefix(&cwd).unwrap().join("data");
        let storage = Storage::open(relative)?;
        assert!(storage.root().is_absolute());
        assert_eq!(storage.root(), temp.path().join("data"));
        Ok(())
    }

    #[test]
    fn opens_concurrently() -> io::Result<()> {
        const WORKERS: usize = 8;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("parent/data");
        let start = std::sync::Barrier::new(WORKERS);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..WORKERS)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        Storage::open(&path)
                    })
                })
                .collect();
            for handle in handles {
                assert_eq!(handle.join().unwrap()?.root(), path);
            }
            Ok(())
        })
    }

    #[test]
    fn creates_and_reopens_nested_directory() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("parent/data");
        assert_eq!(Storage::open(&path)?.root(), path);
        assert!(path.is_dir());
        assert_eq!(Storage::open(&path)?.root(), path);
        Ok(())
    }

    #[test]
    fn opens_existing_directory() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("existing");
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path)?;
        assert_eq!(Storage::open(&path)?.root(), path);
        Ok(())
    }

    #[test]
    fn rejects_file() -> io::Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        assert!(Storage::open(file.path()).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn checks_permissions_without_changing_existing_modes() -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("data");
        let mode =
            |path: &Path| Ok::<_, io::Error>(fs::metadata(path)?.permissions().mode() & 0o777);
        let parent_mode = mode(temp.path())?;
        Storage::open(&path)?;
        assert_eq!(mode(&path)?, 0o700);
        for insecure in [0o710, 0o701] {
            fs::set_permissions(&path, fs::Permissions::from_mode(insecure))?;
            assert_eq!(
                Storage::open(&path).unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            assert_eq!(mode(&path)?, insecure);
        }
        assert_eq!(mode(temp.path())?, parent_mode);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let link = temp.path().join("link");
        let target = temp.path().join("private");
        Storage::open(&target)?;
        std::os::unix::fs::symlink(target, &link)?;
        assert!(Storage::open(&link).is_err());
        assert!(Storage::open(link.join(".")).is_err());
        Ok(())
    }
}
