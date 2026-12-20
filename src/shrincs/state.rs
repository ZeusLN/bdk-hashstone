//! Storage of SHRINCS state counters.
//!
//! The stateful signing path of SHRINCS uses each one-time key once. Which one-time key a signature
//! uses is selected by a _state counter_: the number of stateful signatures the key has issued so
//! far. **Signing two different messages with the same key and the same counter lets anyone who
//! sees both signatures forge more.** The fallback is always available: a signer without
//! trustworthy state signs on the stateless path, which costs block space instead of security.
//!
//! A [`StateStore`] hands out counters. Its contract follows the specification's rules:
//!
//! * [`StateStore::reserve`] must make the consumption of the returned counter durable _before_ it
//!   returns ("store, then sign"), and must never return the same counter twice for a key.
//! * A key has state only if it was [registered](StateStore::register) when it was generated, or
//!   [resumed](StateStore::resume) from the live counter that every signer of the key allocates
//!   from. A key the store does not know, for example one restored from a seed backup, has no state
//!   and must sign statelessly.
//! * State is never rolled back: [`StateStore::resume`] only raises a counter, and an
//!   [exhausted](StateStore::mark_exhausted) key stays exhausted.
//! * Never resume from a copy of the state, such as a backup, a snapshot or another device's file,
//!   nor from the counters seen on chain: none of them shows which counters were used by signatures
//!   that were never published.
//! * Two devices must never sign with the same key unless they allocate from the same live counter.
//!
//! [`MemoryStateStore`] is for tests and for keys which live no longer than the process.
//! [`FileStateStore`] persists counters on a filesystem, which is only as rollback-resistant as
//! the storage underneath it; see its documentation.

use alloc::collections::BTreeMap;
use core::fmt;

use bdk_shrincs::{PublicKey, Structure};

/// The stateful signing state of one SHRINCS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// The number of stateful signatures issued so far, which is the next counter to use.
    Next(u64),
    /// No stateful signature may be made with this key anymore.
    Exhausted,
}

impl KeyState {
    /// The state after `counter` has been consumed for a tree of the given structure.
    fn after(counter: u64, structure: Structure) -> Self {
        match counter.checked_add(1) {
            Some(next) if structure.leaf_position(next).is_some() => KeyState::Next(next),
            _ => KeyState::Exhausted,
        }
    }

    /// The state after resuming `current` at least at `next` for a tree of the given structure.
    fn resumed(current: Option<Self>, structure: Structure, next: u64) -> Self {
        let candidate = match current {
            None => KeyState::Next(next),
            Some(KeyState::Next(n)) => KeyState::Next(n.max(next)),
            Some(KeyState::Exhausted) => KeyState::Exhausted,
        };
        match candidate.usable_counter(structure) {
            Some(c) => KeyState::Next(c),
            None => KeyState::Exhausted,
        }
    }

    /// The counter the next signature would use, if a stateful signature is still possible.
    pub fn usable_counter(self, structure: Structure) -> Option<u64> {
        match self {
            KeyState::Next(counter) if structure.leaf_position(counter).is_some() => Some(counter),
            _ => None,
        }
    }
}

/// A store of SHRINCS state counters. See the [module documentation](self) for the contract.
pub trait StateStore {
    /// The error returned when the store cannot be read or written.
    type Error: fmt::Debug + fmt::Display;

    /// Starts tracking a **newly generated** key, with no signatures issued.
    ///
    /// Must fail if the store already has state for the key: state is never reset.
    fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error>;

    /// The current state of a key, or `None` if the store has no state for it.
    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error>;

    /// Consumes and returns the next counter of a key, after durably recording that it is
    /// consumed. Returns `None` if the store has no state for the key or the key is exhausted, in
    /// which case the caller must sign on the stateless path.
    ///
    /// If this returns an error the caller must not sign with any counter.
    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, Self::Error>;

    /// Permanently disables the stateful path of a key, for example when its state can no longer
    /// be trusted.
    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error>;

    /// Sets the next counter of a key to at least `next`, without ever lowering it.
    ///
    /// An unknown key starts at `Next(next)`, a known key advances to `Next(max(current, next))`,
    /// and an exhausted key stays [`KeyState::Exhausted`]; if the resulting counter selects no leaf
    /// of `structure`, the state becomes [`KeyState::Exhausted`]. Returns the resulting state after
    /// making it durable.
    ///
    /// This is the only way to give state to a key that is not new.
    ///
    /// Give `next` only from the live counter that every signer of this key allocates from. Never
    /// from a backup, a snapshot, another device's file or the chain.
    fn resume(
        &mut self,
        key: &PublicKey,
        structure: Structure,
        next: u64,
    ) -> Result<KeyState, Self::Error>;
}

impl<S: StateStore + ?Sized> StateStore for &mut S {
    type Error = S::Error;

    fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        (**self).register(key)
    }

    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
        (**self).state(key)
    }

    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, Self::Error> {
        (**self).reserve(key, structure)
    }

    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        (**self).mark_exhausted(key)
    }

    fn resume(
        &mut self,
        key: &PublicKey,
        structure: Structure,
        next: u64,
    ) -> Result<KeyState, Self::Error> {
        (**self).resume(key, structure, next)
    }
}

/// The error returned by [`MemoryStateStore`] and [`FileStateStore`] when a key is registered
/// twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyRegistered;

impl fmt::Display for AlreadyRegistered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the store already holds state for this SHRINCS key")
    }
}

impl core::error::Error for AlreadyRegistered {}

/// A [`StateStore`] which keeps counters in memory only.
///
/// The state is lost with the value. Use it for tests, or for keys which are generated, used and
/// discarded within one process. **Never** recreate it for a key that has signed before.
#[derive(Debug, Default)]
pub struct MemoryStateStore {
    states: BTreeMap<PublicKey, KeyState>,
}

impl MemoryStateStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for MemoryStateStore {
    type Error = AlreadyRegistered;

    fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        if self.states.contains_key(key) {
            return Err(AlreadyRegistered);
        }
        self.states.insert(*key, KeyState::Next(0));
        Ok(())
    }

    fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
        Ok(self.states.get(key).copied())
    }

    fn reserve(
        &mut self,
        key: &PublicKey,
        structure: Structure,
    ) -> Result<Option<u64>, Self::Error> {
        let Some(state) = self.states.get_mut(key) else {
            return Ok(None);
        };
        let Some(counter) = state.usable_counter(structure) else {
            *state = KeyState::Exhausted;
            return Ok(None);
        };
        *state = KeyState::after(counter, structure);
        Ok(Some(counter))
    }

    fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
        self.states.insert(*key, KeyState::Exhausted);
        Ok(())
    }

    fn resume(
        &mut self,
        key: &PublicKey,
        structure: Structure,
        next: u64,
    ) -> Result<KeyState, Self::Error> {
        let state = KeyState::resumed(self.states.get(key).copied(), structure, next);
        self.states.insert(*key, state);
        Ok(state)
    }
}

#[cfg(feature = "std")]
pub use file::{FileStateStore, FileStateStoreError};

#[cfg(feature = "std")]
mod file {
    use core::fmt::Write as _;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::path::{Path, PathBuf};
    use std::string::String;
    use std::vec::Vec;

    use bitcoin::hashes::{Hash as _, sha256};

    use super::*;

    /// The error returned by [`FileStateStore`].
    #[derive(Debug)]
    pub enum FileStateStoreError {
        /// The key is already registered.
        AlreadyRegistered,
        /// Another process, or a crashed one, holds the lock of this key.
        ///
        /// If a previous process crashed while reserving a counter, the lock file is left behind
        /// on purpose: whether the counter was consumed is unknown. Removing the lock file by hand
        /// is only safe after [marking the key exhausted](StateStore::mark_exhausted) (which takes
        /// no lock and writes a permanent marker that survives any late writer) or after making
        /// sure no signature was released.
        Locked(PathBuf),
        /// The state file does not have the expected content.
        Corrupt(PathBuf),
        /// An I/O error.
        Io(io::Error),
    }

    impl fmt::Display for FileStateStoreError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::AlreadyRegistered => fmt::Display::fmt(&AlreadyRegistered, f),
                Self::Locked(path) => write!(f, "SHRINCS state is locked by {}", path.display()),
                Self::Corrupt(path) => {
                    write!(f, "SHRINCS state file {} is corrupt", path.display())
                }
                Self::Io(e) => write!(f, "SHRINCS state I/O error: {e}"),
            }
        }
    }

    impl std::error::Error for FileStateStoreError {}

    impl From<io::Error> for FileStateStoreError {
        fn from(e: io::Error) -> Self {
            Self::Io(e)
        }
    }

    /// A [`StateStore`] which keeps one small file per key in a directory.
    ///
    /// Every update is written to a temporary file, flushed to the device, and atomically renamed
    /// over the previous state before [`reserve`](StateStore::reserve) returns; a lock file per key
    /// excludes concurrent signers.
    ///
    /// # This is not rollback-resistant storage
    ///
    /// A filesystem can be restored from a snapshot or a backup, copied to another machine, or
    /// synchronized by a cloud client, and every one of those silently rolls the counter back and
    /// leads to one-time key reuse. The SHRINCS specification asks for rollback-resistant storage
    /// such as a secure element or a TPM counter. Use this store only where you control those
    /// risks: exclude the directory from backups and snapshots, never copy it, and when in doubt
    /// call [`mark_exhausted`](StateStore::mark_exhausted) or sign statelessly.
    #[derive(Debug)]
    pub struct FileStateStore {
        dir: PathBuf,
    }

    struct Lock(PathBuf);

    impl Drop for Lock {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    impl FileStateStore {
        /// Opens the store in `dir`, creating the directory if it does not exist.
        pub fn open(dir: impl AsRef<Path>) -> Result<Self, FileStateStoreError> {
            fs::create_dir_all(dir.as_ref())?;
            Ok(Self {
                dir: dir.as_ref().to_path_buf(),
            })
        }

        fn path(&self, key: &PublicKey, extension: &str) -> PathBuf {
            self.dir.join(format!("{key}.{extension}"))
        }

        fn lock(&self, key: &PublicKey) -> Result<Lock, FileStateStoreError> {
            let path = self.path(key, "lock");
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => Ok(Lock(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    Err(FileStateStoreError::Locked(path))
                }
                Err(e) => Err(e.into()),
            }
        }

        fn read(&self, key: &PublicKey) -> Result<Option<KeyState>, FileStateStoreError> {
            if self.path(key, "exhausted").try_exists()? {
                return Ok(Some(KeyState::Exhausted));
            }
            let path = self.path(key, "state");
            let mut bytes = Vec::new();
            match File::open(&path) {
                Ok(mut file) => {
                    file.read_to_end(&mut bytes)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let Ok(content) = core::str::from_utf8(&bytes) else {
                return Err(FileStateStoreError::Corrupt(path));
            };
            parse_record(key, content)
                .map(Some)
                .ok_or(FileStateStoreError::Corrupt(path))
        }

        pub(super) fn write(
            &self,
            key: &PublicKey,
            state: KeyState,
        ) -> Result<(), FileStateStoreError> {
            let tmp = self.path(key, "tmp");
            let path = self.path(key, "state");
            let content = format_record(key, state);
            let mut file = File::create(&tmp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, &path)?;
            // Make the rename itself durable.
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        }
    }

    impl StateStore for FileStateStore {
        type Error = FileStateStoreError;

        fn register(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
            let _lock = self.lock(key)?;
            if self.read(key)?.is_some() {
                return Err(FileStateStoreError::AlreadyRegistered);
            }
            self.write(key, KeyState::Next(0))
        }

        fn state(&self, key: &PublicKey) -> Result<Option<KeyState>, Self::Error> {
            self.read(key)
        }

        fn reserve(
            &mut self,
            key: &PublicKey,
            structure: Structure,
        ) -> Result<Option<u64>, Self::Error> {
            let lock = self.lock(key)?;
            let Some(state) = self.read(key)? else {
                return Ok(None);
            };
            let (next, counter) = match state.usable_counter(structure) {
                Some(counter) => (KeyState::after(counter, structure), Some(counter)),
                None if state == KeyState::Exhausted => return Ok(None),
                None => (KeyState::Exhausted, None),
            };
            if let Err(e) = self.write(key, next) {
                // Whether the update reached the disk is unknown: keep the key locked.
                core::mem::forget(lock);
                return Err(e);
            }
            Ok(counter)
        }

        fn mark_exhausted(&mut self, key: &PublicKey) -> Result<(), Self::Error> {
            // Deliberately ignores the lock: exhausting a key is always safe, and the marker
            // cannot be overwritten by a late writer.
            let marker = self.path(key, "exhausted");
            let mut file = File::create(&marker)?;
            file.write_all(b"exhausted\n")?;
            file.sync_all()?;
            drop(file);
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        }

        fn resume(
            &mut self,
            key: &PublicKey,
            structure: Structure,
            next: u64,
        ) -> Result<KeyState, Self::Error> {
            let lock = self.lock(key)?;
            let current = self.read(key)?;
            let next_state = KeyState::resumed(current, structure, next);
            if current != Some(next_state)
                && let Err(e) = self.write(key, next_state)
            {
                // Whether the update reached the disk is unknown: keep the key locked.
                core::mem::forget(lock);
                return Err(e);
            }
            Ok(next_state)
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hex = String::with_capacity(64);
        for byte in sha256::Hash::hash(bytes).to_byte_array() {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    fn format_record(key: &PublicKey, state: KeyState) -> String {
        let key_hex = sha256_hex(key.as_bytes());
        let mut body = match state {
            KeyState::Next(n) => format!("shrincs-state 1\nkey {key_hex}\nstate next {n}\n"),
            KeyState::Exhausted => format!("shrincs-state 1\nkey {key_hex}\nstate exhausted\n"),
        };
        let check_hex = sha256_hex(body.as_bytes());
        let _ = writeln!(body, "check {check_hex}");
        body
    }

    fn parse_decimal(s: &str) -> Option<u64> {
        if s == "0" {
            return Some(0);
        }
        let bytes = s.as_bytes();
        if !matches!(bytes.first(), Some(b'1'..=b'9')) || !bytes[1..].iter().all(u8::is_ascii_digit)
        {
            return None;
        }
        s.parse().ok()
    }

    fn parse_record(key: &PublicKey, content: &str) -> Option<KeyState> {
        let mut lines = content.split('\n');
        let _header = lines.next()?;
        let _key_line = lines.next()?;
        let state_line = lines.next()?;
        let _check_line = lines.next()?;
        let end = lines.next()?;
        if !end.is_empty() || lines.next().is_some() {
            return None;
        }
        let state = match state_line {
            "state exhausted" => KeyState::Exhausted,
            other => KeyState::Next(parse_decimal(other.strip_prefix("state next ")?)?),
        };
        (content == format_record(key, state)).then_some(state)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn key(tag: u8) -> PublicKey {
        PublicKey::from_bytes([tag; 48])
    }

    fn exercise<S: StateStore>(store: &mut S) {
        let unbalanced = Structure::unbalanced(2);
        // An unknown key has no state: stateless.
        assert_eq!(store.state(&key(1)).unwrap(), None);
        assert_eq!(store.reserve(&key(1), unbalanced).unwrap(), None);
        assert_eq!(store.state(&key(1)).unwrap(), None);

        store.register(&key(1)).unwrap();
        assert!(store.register(&key(1)).is_err());
        assert_eq!(store.state(&key(1)).unwrap(), Some(KeyState::Next(0)));
        // Depth 2 unbalanced: counters 0, 1, 2, then exhausted.
        for expected in 0..3 {
            assert_eq!(store.reserve(&key(1), unbalanced).unwrap(), Some(expected));
        }
        assert_eq!(store.state(&key(1)).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store.reserve(&key(1), unbalanced).unwrap(), None);
        // State is never reset.
        assert!(store.register(&key(1)).is_err());

        // A depth-zero tree has no stateful leaf.
        store.register(&key(2)).unwrap();
        assert_eq!(
            store.reserve(&key(2), Structure::unbalanced(0)).unwrap(),
            None
        );
        assert_eq!(store.state(&key(2)).unwrap(), Some(KeyState::Exhausted));

        // Explicit exhaustion.
        store.register(&key(3)).unwrap();
        let balanced = Structure::balanced(3).unwrap();
        assert_eq!(store.reserve(&key(3), balanced).unwrap(), Some(0));
        store.mark_exhausted(&key(3)).unwrap();
        assert_eq!(store.reserve(&key(3), balanced).unwrap(), None);
    }

    #[test]
    fn memory_store() {
        exercise(&mut MemoryStateStore::new());
    }

    #[test]
    fn counter_overflow_exhausts() {
        let full = Structure::balanced(64).unwrap();
        assert_eq!(
            KeyState::after(u64::MAX - 1, full),
            KeyState::Next(u64::MAX)
        );
        assert_eq!(KeyState::after(u64::MAX, full), KeyState::Exhausted);
        assert_eq!(
            KeyState::Next(u64::MAX).usable_counter(full),
            Some(u64::MAX)
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn file_store() {
        let dir = tempfile::tempdir().unwrap();
        exercise(&mut FileStateStore::open(dir.path()).unwrap());

        // State survives reopening and continues where it stopped.
        let structure = Structure::balanced(4).unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        store.register(&key(9)).unwrap();
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(0));
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(1));
        drop(store);
        let mut store = FileStateStore::open(dir.path()).unwrap();
        assert_eq!(store.state(&key(9)).unwrap(), Some(KeyState::Next(2)));
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(2));

        // A held lock blocks reservation without consuming a counter.
        let lock = dir.path().join(format!("{}.lock", key(9)));
        std::fs::write(&lock, b"").unwrap();
        assert!(matches!(
            store.reserve(&key(9), structure),
            Err(FileStateStoreError::Locked(_))
        ));
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(store.reserve(&key(9), structure).unwrap(), Some(3));

        // A corrupt or unversioned state file is an error, never a reset.
        for bad in [b"next=banana\n".as_slice(), b"next=123\n", b"exhausted\n"] {
            std::fs::write(dir.path().join(format!("{}.state", key(9))), bad).unwrap();
            assert!(matches!(
                store.reserve(&key(9), structure),
                Err(FileStateStoreError::Corrupt(_))
            ));
        }
    }

    fn exercise_resume<S: StateStore>(mut store: S) {
        let structure = Structure::unbalanced(4);

        // An unknown key starts at `next`, and `reserve` returns that counter.
        assert_eq!(
            store.resume(&key(10), structure, 2).unwrap(),
            KeyState::Next(2)
        );
        assert_eq!(store.state(&key(10)).unwrap(), Some(KeyState::Next(2)));
        assert_eq!(store.reserve(&key(10), structure).unwrap(), Some(2));
        assert_eq!(store.state(&key(10)).unwrap(), Some(KeyState::Next(3)));

        // A lower `next` changes nothing; a higher `next` raises it.
        assert_eq!(
            store.resume(&key(10), structure, 1).unwrap(),
            KeyState::Next(3)
        );
        assert_eq!(store.state(&key(10)).unwrap(), Some(KeyState::Next(3)));
        assert_eq!(
            store.resume(&key(10), structure, 4).unwrap(),
            KeyState::Next(4)
        );
        assert_eq!(store.reserve(&key(10), structure).unwrap(), Some(4));
        assert_eq!(store.state(&key(10)).unwrap(), Some(KeyState::Exhausted));

        // An exhausted key stays exhausted.
        assert_eq!(
            store.resume(&key(10), structure, 0).unwrap(),
            KeyState::Exhausted
        );
        assert_eq!(store.state(&key(10)).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store.reserve(&key(10), structure).unwrap(), None);

        store.register(&key(11)).unwrap();
        store.mark_exhausted(&key(11)).unwrap();
        assert_eq!(
            store.resume(&key(11), structure, 1).unwrap(),
            KeyState::Exhausted
        );
        assert_eq!(store.reserve(&key(11), structure).unwrap(), None);

        // A counter past the tree gives `Exhausted`, for unknown and known keys.
        assert_eq!(
            store.resume(&key(12), structure, 5).unwrap(),
            KeyState::Exhausted
        );
        assert_eq!(store.state(&key(12)).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store.reserve(&key(12), structure).unwrap(), None);

        store.register(&key(13)).unwrap();
        assert_eq!(
            store.resume(&key(13), structure, 5).unwrap(),
            KeyState::Exhausted
        );
        assert_eq!(store.state(&key(13)).unwrap(), Some(KeyState::Exhausted));

        // Forwarding `&mut S` impl.
        let store_ref = &mut store;
        assert_eq!(
            store_ref.resume(&key(14), structure, 1).unwrap(),
            KeyState::Next(1)
        );
        assert_eq!(store_ref.reserve(&key(14), structure).unwrap(), Some(1));
    }

    #[test]
    fn resume_memory_store_raises_without_lowering() {
        exercise_resume(MemoryStateStore::new());
    }

    #[cfg(feature = "std")]
    #[test]
    fn resume_file_store_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        exercise_resume(FileStateStore::open(dir.path()).unwrap());

        let structure = Structure::unbalanced(4);
        let mut store = FileStateStore::open(dir.path()).unwrap();
        assert_eq!(
            store.resume(&key(20), structure, 3).unwrap(),
            KeyState::Next(3)
        );
        assert_eq!(
            store.resume(&key(21), structure, 5).unwrap(),
            KeyState::Exhausted
        );
        drop(store);

        let mut store = FileStateStore::open(dir.path()).unwrap();
        assert_eq!(store.state(&key(20)).unwrap(), Some(KeyState::Next(3)));
        assert_eq!(store.state(&key(21)).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store.reserve(&key(20), structure).unwrap(), Some(3));

        // A held lock blocks `resume` without advancing the counter.
        let lock = dir.path().join(format!("{}.lock", key(20)));
        std::fs::write(&lock, b"").unwrap();
        assert!(matches!(
            store.resume(&key(20), structure, 4),
            Err(FileStateStoreError::Locked(_))
        ));
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(store.state(&key(20)).unwrap(), Some(KeyState::Next(4)));
    }

    #[cfg(feature = "std")]
    #[test]
    fn new_format_record_truncation_is_corrupt_and_full_record_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        let b8 = Structure::balanced(8).unwrap();
        for (tag, st, next, exp) in [
            (30, b8, 123, KeyState::Next(123)),
            (31, Structure::unbalanced(0), 0, KeyState::Exhausted),
        ] {
            let k = key(tag);
            store.resume(&k, st, next).unwrap();
            let path = dir.path().join(format!("{k}.state"));
            let full = std::fs::read(&path).unwrap();
            assert!(full.starts_with(b"shrincs-state 1\n"));
            for len in 0..full.len() {
                std::fs::write(&path, &full[..len]).unwrap();
                assert!(matches!(
                    store.state(&k),
                    Err(FileStateStoreError::Corrupt(_))
                ));
            }
            std::fs::write(&path, &full).unwrap();
            assert_eq!(store.state(&k).unwrap(), Some(exp));
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn new_format_record_rejects_modified_counter_or_checksum() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        let k = key(32);
        store
            .resume(&k, Structure::balanced(8).unwrap(), 123)
            .unwrap();
        let path = dir.path().join(format!("{k}.state"));
        let full = std::fs::read_to_string(&path).unwrap();
        for bad_n in ["223", "133", "124"] {
            let mod_n = full.replace("\nstate next 123\n", &format!("\nstate next {bad_n}\n"));
            std::fs::write(&path, mod_n).unwrap();
            assert!(matches!(
                store.state(&k),
                Err(FileStateStoreError::Corrupt(_))
            ));
        }
        let check_pos = full.rfind("check ").unwrap() + "check ".len();
        assert_eq!(full.len() - 1 - check_pos, 64);
        for i in check_pos..check_pos + 64 {
            let mut bytes = full.as_bytes().to_vec();
            bytes[i] = if bytes[i] == b'0' { b'1' } else { b'0' };
            std::fs::write(&path, &bytes).unwrap();
            assert!(matches!(
                store.state(&k),
                Err(FileStateStoreError::Corrupt(_))
            ));
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn new_format_record_rejects_key_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        store
            .resume(&key(33), Structure::balanced(8).unwrap(), 42)
            .unwrap();
        let bytes = std::fs::read(dir.path().join(format!("{}.state", key(33)))).unwrap();
        std::fs::write(dir.path().join(format!("{}.state", key(34))), bytes).unwrap();
        assert!(matches!(
            store.state(&key(34)),
            Err(FileStateStoreError::Corrupt(_))
        ));
    }

    #[cfg(feature = "std")]
    #[test]
    fn exhausted_marker_defeats_late_writer() {
        let dir = tempfile::tempdir().unwrap();
        let mut store1 = FileStateStore::open(dir.path()).unwrap();
        let mut store2 = FileStateStore::open(dir.path()).unwrap();
        let k = key(38);
        let structure = Structure::balanced(8).unwrap();
        store1.write(&k, KeyState::Next(5)).unwrap();
        store2.mark_exhausted(&k).unwrap();
        store1.write(&k, KeyState::Next(6)).unwrap();
        assert_eq!(store1.state(&k).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store1.reserve(&k, structure).unwrap(), None);
        let mut store3 = FileStateStore::open(dir.path()).unwrap();
        assert_eq!(store3.state(&k).unwrap(), Some(KeyState::Exhausted));
        assert_eq!(store3.reserve(&k, structure).unwrap(), None);
    }

    #[cfg(feature = "std")]
    #[test]
    fn mark_exhausted_succeeds_while_locked_and_blocks_future_reserves() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        let k = key(39);
        store.register(&k).unwrap();
        let lock = dir.path().join(format!("{k}.lock"));
        std::fs::write(&lock, b"").unwrap();
        store.mark_exhausted(&k).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join(format!("{k}.exhausted"))).unwrap(),
            b"exhausted\n"
        );
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(
            store.reserve(&k, Structure::balanced(8).unwrap()).unwrap(),
            None
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn exhausted_key_rejects_resume_and_register() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileStateStore::open(dir.path()).unwrap();
        let structure = Structure::balanced(8).unwrap();
        for (tag, register_first) in [(40, false), (41, true)] {
            let k = key(tag);
            if register_first {
                store.register(&k).unwrap();
            }
            store.mark_exhausted(&k).unwrap();
            assert_eq!(store.resume(&k, structure, 1).unwrap(), KeyState::Exhausted);
            assert!(matches!(
                store.register(&k),
                Err(FileStateStoreError::AlreadyRegistered)
            ));
        }
    }
}
