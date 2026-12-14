//! Files that clients upload, such as profile avatars.
//!
//! Files are stored in a directory below the data directory and addressed by
//! object names like `profiles/<id>`, which mirror the paths clients use to
//! download them. Object names are restricted to a few characters, so that
//! they always map to a path inside the directory.

use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;
use tokio::fs::{File, OpenOptions};

/// Longest accepted object name segment.
const MAX_SEGMENT_LENGTH: usize = 64;

/// Local directory holding uploaded files.
#[derive(Debug, Clone)]
pub struct FileStore {
    root: PathBuf,
}

/// Set of object names that a request is currently writing.
#[derive(Debug, Clone, Default)]
pub struct WriteLocks {
    names: Arc<Mutex<HashSet<String>>>,
}

/// Exclusive right to write one object, released when dropped.
#[derive(Debug)]
pub struct WriteLock {
    locks: WriteLocks,
    name: String,
}

impl WriteLocks {
    /// Locks `name`, or returns `None` if another request holds the lock.
    pub fn try_lock(&self, name: &str) -> Option<WriteLock> {
        self.names().insert(name.to_owned()).then(|| WriteLock {
            locks: self.clone(),
            name: name.to_owned(),
        })
    }

    fn names(&self) -> MutexGuard<'_, HashSet<String>> {
        // A panic while holding the lock cannot leave the set inconsistent.
        self.names
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        self.locks.names().remove(&self.name);
    }
}

/// Checks that `name` is a valid object name: one to four segments separated
/// by a slash, each made of letters, digits, `-`, `_`, `=` and `.`, and not
/// starting with a dot.
pub fn is_valid_name(name: &str) -> bool {
    let segments: Vec<&str> = name.split('/').collect();
    (1..=4).contains(&segments.len())
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && !segment.starts_with('.')
                && segment.len() <= MAX_SEGMENT_LENGTH
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_=.".contains(&byte))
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
        // partially written file. Its name starts with a dot, so it is never
        // a valid object name.
        let file_name = path.file_name().unwrap_or_default().to_string_lossy();
        let temporary = path.with_file_name(format!(".{file_name}.upload"));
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

    /// Returns the size of the file stored under `name`.
    pub async fn size(&self, name: &str) -> anyhow::Result<Option<u64>> {
        match tokio::fs::metadata(self.path(name)?).await {
            Ok(metadata) => Ok(Some(metadata.len())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Opens the file stored under `name` for reading.
    pub async fn open(&self, name: &str) -> anyhow::Result<Option<File>> {
        match File::open(self.path(name)?).await {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Opens the file stored under `name` for appending, creating it if
    /// needed.
    pub async fn open_append(&self, name: &str) -> anyhow::Result<File> {
        let path = self.path(name)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        Ok(OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?)
    }

    /// Shortens the file stored under `name` to `length` bytes.
    pub async fn truncate(&self, name: &str, length: u64) -> anyhow::Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .open(self.path(name)?)
            .await?;
        file.set_len(length).await?;
        Ok(())
    }

    /// Moves the file stored under `from` to `to`, replacing any file there.
    pub async fn rename(&self, from: &str, to: &str) -> anyhow::Result<()> {
        let target = self.path(to)?;
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::rename(self.path(from)?, target).await?;
        Ok(())
    }

    /// Deletes the files in directory `dir` that were last modified before
    /// `cutoff`, and returns their names.
    pub async fn delete_older_than(
        &self,
        dir: &str,
        cutoff: SystemTime,
    ) -> anyhow::Result<Vec<String>> {
        let mut entries = match tokio::fs::read_dir(self.path(dir)?).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut deleted = Vec::new();
        while let Some(entry) = entries.next_entry().await? {
            let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let name = format!("{dir}/{file_name}");
            let metadata = entry.metadata().await?;
            if is_valid_name(&name) && metadata.is_file() && metadata.modified()? < cutoff {
                self.delete(&name).await?;
                deleted.push(name);
            }
        }
        Ok(deleted)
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
        for valid in [
            "profiles/abc-_=",
            "a",
            "A1/b2",
            "groups/a/b",
            "stickers/a/full/0",
            "stickers/a/manifest.proto",
        ] {
            assert!(is_valid_name(valid), "{valid}");
        }
        for invalid in [
            "",
            "/",
            "a/",
            "/a",
            "a/b/c/d/e",
            "a//b",
            ".",
            "..",
            "a/..",
            ".a",
            "a/.b",
            "a b",
            "a\\b",
            "ä",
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
    async fn stores_dotted_names_without_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path());
        store.put("stickers/a/manifest.proto", b"m").await.unwrap();
        store.put("stickers/a/full/0", b"s").await.unwrap();
        let got = store.get("stickers/a/manifest.proto").await.unwrap();
        assert_eq!(got.as_deref(), Some(&b"m"[..]));
        let mut names: Vec<_> = std::fs::read_dir(dir.path().join("stickers/a"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["full", "manifest.proto"]);
    }

    #[test]
    fn write_locks() {
        let locks = WriteLocks::default();
        let lock = locks.try_lock("a").unwrap();
        assert!(locks.try_lock("a").is_none());
        assert!(locks.try_lock("b").is_some());
        drop(lock);
        assert!(locks.try_lock("a").is_some());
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

    #[tokio::test]
    async fn append_truncate_and_rename() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path());
        assert_eq!(store.size("uploads/a").await.unwrap(), None);
        for chunk in [b"abc", b"def"] {
            let mut file = store.open_append("uploads/a").await.unwrap();
            file.write_all(chunk).await.unwrap();
            file.flush().await.unwrap();
        }
        assert_eq!(store.size("uploads/a").await.unwrap(), Some(6));
        store.truncate("uploads/a", 4).await.unwrap();
        store.rename("uploads/a", "attachments/a").await.unwrap();
        assert_eq!(store.size("uploads/a").await.unwrap(), None);
        let mut contents = String::new();
        let mut file = store.open("attachments/a").await.unwrap().unwrap();
        file.read_to_string(&mut contents).await.unwrap();
        assert_eq!(contents, "abcd");
        assert!(store.open("attachments/b").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn delete_older_than() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path());
        assert!(
            store
                .delete_older_than("attachments", SystemTime::now())
                .await
                .unwrap()
                .is_empty()
        );
        store.put("attachments/a", b"x").await.unwrap();
        store.put("profiles/b", b"x").await.unwrap();
        let past = SystemTime::now() - std::time::Duration::from_secs(60);
        assert!(
            store
                .delete_older_than("attachments", past)
                .await
                .unwrap()
                .is_empty()
        );
        let future = SystemTime::now() + std::time::Duration::from_secs(60);
        let deleted = store
            .delete_older_than("attachments", future)
            .await
            .unwrap();
        assert_eq!(deleted, vec!["attachments/a".to_owned()]);
        assert!(store.get("profiles/b").await.unwrap().is_some());
    }
}
