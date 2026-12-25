use flexi_logger::{writers::LogWriter, DeferredNow};
use log::Record;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

const RETRY_DELAY: Duration = Duration::from_secs(1);

/// Synchronous file output with fallible rotation. The current descriptor stays
/// open until its replacement is installed, including when opening a file fails.
pub(super) struct RotatingWriter {
    state: Mutex<State>,
}

struct State {
    file: File,
    path: PathBuf,
    dir: PathBuf,
    app_name: String,
    basename: String,
    size: u64,
    max_size: u64,
    max_files: usize,
    retry_at: Option<Instant>,
}

impl RotatingWriter {
    pub(super) fn new(
        dir: PathBuf,
        app_name: &str,
        pid: u32,
        max_size: u64,
        max_files: usize,
    ) -> io::Result<Self> {
        let basename = format!("{app_name}.{pid}");
        let path = dir.join(format!("{basename}.log"));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        let state = State {
            file,
            path,
            dir,
            app_name: app_name.to_string(),
            basename,
            size,
            max_size,
            max_files: max_files.max(1),
            retry_at: None,
        };
        // Earlier runs left their files under other PIDs, and a process that
        // never fills a file would never reach the cleanup of a rotation.
        if let Err(err) = state.cleanup() {
            let _ = writeln!(io::stderr(), "Log cleanup failed: {err}");
        }
        Ok(Self {
            state: Mutex::new(state),
        })
    }

    fn write_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let mut diagnostic = None;
        // Rotate before the record that would pass the limit, so that
        // `max_files` full archives fit in the quota of `cleanup`.
        let full = state.size > 0 && state.size.saturating_add(bytes.len() as u64) > state.max_size;
        if full && state.retry_at.is_none_or(|at| now >= at) {
            // Bound expensive filesystem retries and diagnostics during EMFILE.
            match state.rotate() {
                Ok(cleanup_error) => {
                    state.retry_at = None;
                    diagnostic = cleanup_error.map(|err| ("Log cleanup failed", err));
                }
                Err(err) => {
                    state.retry_at = Some(now + RETRY_DELAY);
                    diagnostic = Some(("Log rotation failed; keeping current file", err));
                }
            }
        }
        let result = state.file.write_all(bytes);
        if result.is_ok() {
            state.size = state.size.saturating_add(bytes.len() as u64);
        }
        drop(state);
        // Do not take the stderr lock while holding the file lock.
        if let Some((message, err)) = diagnostic {
            let _ = writeln!(io::stderr(), "{message}: {err}");
        }
        result
    }
}

impl LogWriter for RotatingWriter {
    fn write(&self, now: &mut DeferredNow, record: &Record) -> io::Result<()> {
        // User Display implementations may panic or log recursively. Format
        // before taking the file lock so neither can poison or deadlock it.
        let mut bytes = Vec::with_capacity(256);
        super::log_format(&mut bytes, now, record)?;
        bytes.push(b'\n');
        self.write_bytes(&bytes)
    }

    fn flush(&self) -> io::Result<()> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file
            .flush()
    }
}

impl State {
    fn rotate(&mut self) -> io::Result<Option<io::Error>> {
        let timestamp = chrono::Local::now()
            .format("r%Y%m%d_%H%M%S_%6f")
            .to_string();
        let mut collision = 0u64;
        // create_new protects against leftover staging files and clock collisions.
        let (staging, archive, replacement) = loop {
            let name = if collision == 0 {
                format!("{}.{}.log", self.basename, timestamp)
            } else {
                format!("{}.{}.restart-{collision:04}.log", self.basename, timestamp)
            };
            collision = collision.saturating_add(1);
            let archive = self.dir.join(name);
            if archive.try_exists()? {
                continue;
            }
            let staging = archive.with_extension("tmp");
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staging)
            {
                Ok(file) => break (staging, archive, file),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        };

        if let Err(err) = fs::rename(&self.path, &archive) {
            drop(replacement);
            let _ = fs::remove_file(&staging);
            return Err(err);
        }
        let current = self.dir.join(format!("{}.log", self.basename));
        if let Err(err) = fs::rename(&staging, &current) {
            // Track the real location even if rollback also fails. The open file
            // remains writable, and a later attempt can rotate from that path.
            if fs::rename(&archive, &self.path).is_err() {
                self.path = archive;
            }
            drop(replacement);
            let _ = fs::remove_file(&staging);
            return Err(err);
        }
        self.file = replacement;
        self.path = current;
        self.size = 0;
        // Cleanup is best effort. An error must not stop writing the new file.
        Ok(self.cleanup().err())
    }

    /// Deletes the oldest logs of this service, whichever process wrote them,
    /// until everything but our current file fits in `max_size * max_files`.
    fn cleanup(&self) -> io::Result<()> {
        let mut history = Vec::new();
        let mut total = 0u64;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = parse_log_name(&self.app_name, &entry.file_name().to_string_lossy())
            else {
                continue;
            };
            if path == self.path || !entry.file_type()?.is_file() {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                // Another process of this service is cleaning up as well.
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            total = total.saturating_add(metadata.len());
            history.push((metadata.modified()?, path, metadata.len(), name));
        }
        history.sort_unstable();
        // The newest one stays even if it alone is over the quota: a file that
        // could not be rotated for a while is the one worth reading.
        history.pop();

        let quota = self.max_size.saturating_mul(self.max_files as u64);
        let mut failure = None;
        for (_, path, len, name) in history {
            if total <= quota {
                break;
            }
            // Archives are no longer written to, a current file may be.
            if !name.archived && process_alive(name.pid) {
                continue;
            }
            match fs::remove_file(path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => {
                    failure.get_or_insert(err);
                }
                _ => total = total.saturating_sub(len),
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LogName {
    pid: u32,
    archived: bool,
}

/// Parses `app.PID.log` and `app.PID.rTIMESTAMP[.restart-NNNN].log`.
fn parse_log_name(app_name: &str, file_name: &str) -> Option<LogName> {
    let rest = file_name
        .strip_prefix(app_name)?
        .strip_prefix('.')?
        .strip_suffix(".log")?;
    let (pid, archived) = match rest.split_once('.') {
        None => (rest, false),
        Some((pid, tail)) if tail.starts_with('r') => (pid, true),
        Some(_) => return None,
    };
    Some(LogName {
        pid: pid.parse().ok()?,
        archived,
    })
}

/// Whether a process has this PID, "yes" when in doubt. A reused PID only
/// delays the cleanup. The answer is right inside a container too, because
/// the writers of one log directory share a PID namespace.
#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return true;
    };
    // Unlike reading /proc, this needs no file descriptor.
    // SAFETY: signal 0 is not delivered, it only checks the PID.
    let found = unsafe { libc::kill(pid, 0) } == 0;
    found || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn process_alive(pid: u32) -> bool {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(pid);
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), ProcessRefreshKind::new());
    system.process(pid).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::Path, time::SystemTime};

    /// Above the PID limit of every supported system, so nothing runs as it.
    const DEAD_PID: u32 = 999_999_999;

    fn write_aged(dir: &Path, name: &str, len: usize, age_secs: u64) {
        let file = File::create(dir.join(name)).unwrap();
        (&file).write_all(&vec![b'x'; len]).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(age_secs))
            .unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    #[test]
    fn failed_rotation_keeps_writing_and_recovers() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("logs");
        fs::create_dir(&dir).unwrap();
        let writer = RotatingWriter::new(dir.clone(), "app", 1, 8, 3).unwrap();
        writer.write_bytes(b"before\n").unwrap();
        let moved = root.path().join("moved");
        fs::rename(&dir, &moved).unwrap();
        writer.write_bytes(b"during\n").unwrap();
        assert_eq!(
            fs::read(moved.join("app.1.log")).unwrap(),
            b"before\nduring\n"
        );
        fs::rename(&moved, &dir).unwrap();
        writer.state.lock().unwrap().retry_at = None;
        writer.write_bytes(b"after\n").unwrap();
        assert_eq!(fs::read(dir.join("app.1.log")).unwrap(), b"after\n");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    #[test]
    fn failed_install_rolls_back_and_keeps_original_file() {
        let dir = tempfile::tempdir().unwrap();
        let writer = RotatingWriter::new(dir.path().into(), "app", 1, 8, 3).unwrap();
        writer.write_bytes(b"before\n").unwrap();
        let current = dir.path().join("app.1.log");
        let old = dir.path().join("old.log");
        fs::rename(&current, &old).unwrap();
        writer.state.lock().unwrap().path = old.clone();
        // A directory at the destination makes installation fail after archiving.
        fs::create_dir(&current).unwrap();
        writer.write_bytes(b"during\n").unwrap();
        assert_eq!(fs::read(&old).unwrap(), b"before\nduring\n");
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            2,
            "staging/archive leaked"
        );
        fs::remove_dir(&current).unwrap();
        writer.state.lock().unwrap().retry_at = None;
        writer.write_bytes(b"after\n").unwrap();
        assert_eq!(fs::read(&current).unwrap(), b"after\n");
        assert!(!old.exists());
    }

    #[test]
    fn start_deletes_the_oldest_logs_of_earlier_processes() {
        let dir = tempfile::tempdir().unwrap();
        write_aged(dir.path(), "app.999999991.log", 10, 50);
        write_aged(dir.path(), "app.999999992.r1.log", 10, 40);
        write_aged(dir.path(), "app.999999992.log", 10, 30);
        write_aged(dir.path(), "app.999999993.r2.restart-0001.log", 10, 20);
        write_aged(dir.path(), "app.999999993.log", 10, 10);
        RotatingWriter::new(dir.path().into(), "app", DEAD_PID, 10, 3).unwrap();
        assert_eq!(
            names(dir.path()),
            [
                "app.999999992.log",
                "app.999999993.log",
                "app.999999993.r2.restart-0001.log",
                "app.999999999.log",
            ]
        );
    }

    #[test]
    fn rotation_keeps_max_files_archives_across_processes() {
        let dir = tempfile::tempdir().unwrap();
        write_aged(dir.path(), "app.999999991.log", 7, 20);
        write_aged(dir.path(), "app.999999991.r1.log", 7, 10);
        let writer = RotatingWriter::new(dir.path().into(), "app", DEAD_PID, 7, 3).unwrap();
        for _ in 0..12 {
            writer.write_bytes(b"record\n").unwrap();
        }
        let left = names(dir.path());
        assert_eq!(left.len(), 4, "{left:?}");
        assert!(left.iter().all(|name| name.starts_with("app.999999999.")));
    }

    #[test]
    fn cleanup_skips_running_processes_and_unrelated_files() {
        let dir = tempfile::tempdir().unwrap();
        let live = std::process::id();
        write_aged(dir.path(), &format!("app.{live}.log"), 100, 90);
        write_aged(dir.path(), &format!("app.{live}.r1.log"), 100, 80);
        let unrelated = [
            "app.log",
            "app.settings.log",
            "app.999999991.old.log",
            "app.999999991.r1.tmp",
            "app2.999999991.log",
            "native.log",
        ];
        for name in unrelated {
            write_aged(dir.path(), name, 100, 70);
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("native.log", dir.path().join("app.999999992.log")).unwrap();
        write_aged(dir.path(), "app.999999993.log", 1, 10);

        RotatingWriter::new(dir.path().into(), "app", DEAD_PID, 10, 3).unwrap();

        let left = names(dir.path());
        let mut expected = unrelated.map(String::from).to_vec();
        // The live process still writes to its current file, not to its archive.
        expected.push(format!("app.{live}.log"));
        expected.push("app.999999993.log".into());
        expected.push(format!("app.{DEAD_PID}.log"));
        #[cfg(unix)]
        expected.push("app.999999992.log".into());
        expected.sort();
        assert_eq!(left, expected);
    }

    #[test]
    fn newest_history_stays_when_it_alone_is_over_the_quota() {
        let dir = tempfile::tempdir().unwrap();
        write_aged(dir.path(), "app.999999991.log", 100, 20);
        write_aged(dir.path(), "app.999999992.log", 100, 10);
        RotatingWriter::new(dir.path().into(), "app", DEAD_PID, 10, 3).unwrap();
        assert_eq!(
            names(dir.path()),
            ["app.999999992.log", "app.999999999.log"]
        );
    }

    #[test]
    fn concurrent_rotation_preserves_complete_records() {
        let dir = tempfile::tempdir().unwrap();
        let writer = std::sync::Arc::new(
            RotatingWriter::new(dir.path().into(), "app", 1, 128, 1000).unwrap(),
        );
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let writer = writer.clone();
                scope.spawn(move || {
                    for line in 0..100 {
                        writer
                            .write_bytes(format!("{thread}:{line}\n").as_bytes())
                            .unwrap();
                    }
                });
            }
        });
        let mut actual = Vec::new();
        for entry in fs::read_dir(dir.path()).unwrap() {
            actual.extend(
                fs::read_to_string(entry.unwrap().path())
                    .unwrap()
                    .lines()
                    .map(str::to_owned),
            );
        }
        let mut expected = (0..4)
            .flat_map(|thread| (0..100).map(move |line| format!("{thread}:{line}")))
            .collect::<Vec<_>>();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
    }
}
