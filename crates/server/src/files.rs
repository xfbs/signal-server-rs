//! Files that clients upload, such as profile avatars.
//!
//! Files are stored in a directory below the data directory and addressed by
//! object names like `profiles/<id>`, which mirror the paths clients use to
//! download them. Object names are restricted to a few characters, so that
//! they always map to a path inside the directory.

use std::io::ErrorKind;
use std::path::PathBuf;

/// Longest accepted object name segment.
const MAX_SEGMENT_LENGTH: usize = 64;

/// Local directory holding uploaded files.
#[derive(Debug, Clone)]
pub struct FileStore {
    root: PathBuf,
}

/// Checks that `name` is a valid object name: one or two segments separated by
/// a slash, each made of letters, digits, `-`, `_` and `=`.
pub fn is_valid_name(name: &str) -> bool {
    let segments: Vec<&str> = name.split('/').collect();
    (1..=2).contains(&segments.len())
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment.len() <= MAX_SEGMENT_LENGTH
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_=".contains(&byte))
        })
}

impl FileStore {
    /// Creates a store for files in `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, name: &str) -> anyhow::Result<PathBuf> {
        anyhow::ensure!(is_valid_name(name), "invalid object name {name:?}");
        Ok(self.root.join(name))
    }

    /// Stores `contents` under `name`, replacing any existing file.
    pub async fn put(&self, name: &str, contents: &[u8]) -> anyhow::Result<()> {
        let path = self.path(name)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        // Write to a temporary file first, so that readers never see a
        // partially written file.
        let temporary = path.with_extension("upload");
        tokio::fs::write(&temporary, contents).await?;
        tokio::fs::rename(&temporary, &path).await?;
        Ok(())
    }

    /// Reads the file stored under `name`.
    pub async fn get(&self, name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        match tokio::fs::read(self.path(name)?).await {
            Ok(contents) => Ok(Some(contents)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Deletes the file stored under `name`, if there is one.
    pub async fn delete(&self, name: &str) -> anyhow::Result<()> {
        match tokio::fs::remove_file(self.path(name)?).await {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn object_names() {
        for valid in ["profiles/abc-_=", "a", "A1/b2"] {
            assert!(is_valid_name(valid), "{valid}");
        }
        for invalid in [
            "", "/", "a/", "/a", "a/b/c", "..", "a/..", "a b", "a\\b", "ä",
        ] {
            assert!(!is_valid_name(invalid), "{invalid}");
        }
        assert!(!is_valid_name(&"a".repeat(65)));
    }

    proptest! {
        #[test]
        fn valid_names_stay_inside_root(name in "\\PC{0,20}") {
            if is_valid_name(&name) {
                let store = FileStore::new("/root");
                let path = store.path(&name).unwrap();
                prop_assert!(path.starts_with("/root"));
                prop_assert!(path.components().all(|c| matches!(
                    c,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )));
            }
        }
    }

    #[tokio::test]
    async fn put_get_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path());
        assert_eq!(store.get("profiles/a").await.unwrap(), None);
        store.put("profiles/a", b"one").await.unwrap();
        store.put("profiles/a", b"two").await.unwrap();
        assert_eq!(
            store.get("profiles/a").await.unwrap(),
            Some(b"two".to_vec())
        );
        store.delete("profiles/a").await.unwrap();
        store.delete("profiles/a").await.unwrap();
        assert_eq!(store.get("profiles/a").await.unwrap(), None);
        assert!(store.put("../a", b"x").await.is_err());
    }
}
