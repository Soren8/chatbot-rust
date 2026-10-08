use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct CallJournal {
    inner: Arc<Mutex<JournalState>>,
}

#[derive(Debug)]
struct JournalState {
    path: PathBuf,
    calls: BTreeSet<String>,
}

impl CallJournal {
    pub fn open(path: impl AsRef<Path>) -> io::Result<(Self, Vec<String>)> {
        let path = path.as_ref().to_owned();
        let existing = match fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        let orphaned = existing
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        let journal = Self {
            inner: Arc::new(Mutex::new(JournalState {
                path,
                calls: BTreeSet::new(),
            })),
        };
        journal.rewrite()?;
        Ok((journal, orphaned))
    }

    pub fn begin(&self, call_id: impl Into<String>) -> io::Result<()> {
        let mut state = self.inner.lock().expect("call journal poisoned");
        state.calls.insert(call_id.into());
        Self::rewrite_locked(&state)
    }

    pub fn end(&self, call_id: &str) -> io::Result<()> {
        let mut state = self.inner.lock().expect("call journal poisoned");
        state.calls.remove(call_id);
        Self::rewrite_locked(&state)
    }

    fn rewrite(&self) -> io::Result<()> {
        let state = self.inner.lock().expect("call journal poisoned");
        Self::rewrite_locked(&state)
    }

    fn rewrite_locked(state: &JournalState) -> io::Result<()> {
        let tmp = state.path.with_extension("journal.tmp");
        let mut file = OpenOptions::new().create(true).truncate(true).write(true).open(&tmp)?;
        for call in &state.calls {
            writeln!(file, "{call}")?;
        }
        file.sync_all()?;
        fs::rename(tmp, &state.path)
    }
}
