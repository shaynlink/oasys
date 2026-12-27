//! `oasys native logs`: what every application wrote, in one timeline. oasys-vmd already writes all
//! of it on the Mac, which makes a log server unnecessary.

use super::rollout::machine_name;
use super::store::Layout;
use crate::watch::local_time;
use crate::watch_logs::{sanitize, split_cri};
use anyhow::{Result, bail};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use time::{Date, Month, OffsetDateTime};

const POLL: Duration = Duration::from_millis(300);

pub struct LogQuery {
    /// `<project>-<environment>`, or one of its applications with `/<app>`, or of its replicas; everything without it.
    pub target: Option<String>,
    pub since: Option<Duration>,
    pub grep: Option<String>,
    /// Last matching lines shown.
    pub lines: usize,
    pub follow: bool,
}

struct Entry {
    /// UTC, as written by oasys-vmd: always the same length, so that text order is time order.
    time: String,
    source: String,
    message: String,
}

/// A log being read. It stays open when `rotate_log` sets the file aside, to read its end.
struct Source {
    name: String,
    path: PathBuf,
    reader: BufReader<File>,
    /// Beginning of a line whose end is not written yet.
    unfinished: Vec<u8>,
    /// Pieces of a long line, and the time of the first one.
    pieces: Option<(String, String)>,
}

impl Source {
    fn open(name: &str, path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            name: name.into(),
            path: path.into(),
            reader: BufReader::new(File::open(path)?),
            unfinished: Vec::new(),
            pieces: None,
        })
    }

    /// Reads up to the current end of the file.
    fn read(&mut self, entries: &mut Vec<Entry>) -> std::io::Result<()> {
        loop {
            self.reader.read_until(b'\n', &mut self.unfinished)?;
            if self.unfinished.pop_if(|last| *last == b'\n').is_none() {
                return Ok(());
            }
            let line = std::mem::take(&mut self.unfinished);
            let line = String::from_utf8_lossy(&line);
            let (Some((time, _)), Some((text, continues))) =
                (line.split_once(' '), split_cri(&line))
            else {
                continue;
            };
            let (time, mut message) = self
                .pieces
                .take()
                .unwrap_or_else(|| (time.to_string(), String::new()));
            message.push_str(text);
            if continues {
                self.pieces = Some((time, message));
            } else {
                entries.push(Entry {
                    time,
                    source: self.name.clone(),
                    message: sanitize(&message),
                });
            }
        }
    }

    /// Reads what is new, across a rotation.
    fn poll(&mut self, entries: &mut Vec<Entry>) -> std::io::Result<()> {
        let current = match std::fs::metadata(&self.path) {
            Ok(metadata) => Some(metadata.ino()),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        // After looking at the path: nothing is written to the previous file once it is replaced.
        self.read(entries)?;
        if current.is_some_and(|inode| Some(inode) != self.inode()) {
            self.reader = BufReader::new(File::open(&self.path)?);
            self.unfinished.clear();
            self.read(entries)?;
        }
        Ok(())
    }

    fn inode(&self) -> Option<u64> {
        Some(self.reader.get_ref().metadata().ok()?.ino())
    }
}

impl LogQuery {
    /// Applications asked for that have a log: their name, and its file.
    fn find(&self, layout: &Layout) -> Result<Vec<(String, PathBuf)>> {
        let mut found = Vec::new();
        for (namespace, environment) in layout.environments()? {
            // A runner keeps the log of its last machine that failed.
            for app in environment.apps.keys().chain(environment.runners.keys()) {
                let whole = format!("{namespace}/{app}");
                for slot in environment.scale(app).slots() {
                    let machine = machine_name(app, slot);
                    let name = format!("{namespace}/{machine}");
                    let path = layout.app_log(&namespace, &machine);
                    let asked = self
                        .target
                        .as_ref()
                        .is_none_or(|target| [&namespace, &whole, &name].contains(&target));
                    if asked && path.is_file() {
                        found.push((name, path));
                    }
                }
            }
        }
        Ok(found)
    }

    fn matches(&self, entry: &Entry, oldest: Option<&str>) -> bool {
        oldest.is_none_or(|oldest| entry.time.as_str() >= oldest)
            && self
                .grep
                .as_ref()
                .is_none_or(|text| entry.message.to_lowercase().contains(&text.to_lowercase()))
    }
}

pub fn show(layout: &Layout, query: &LogQuery) -> Result<()> {
    let found = query.find(layout)?;
    if found.is_empty() {
        match &query.target {
            Some(target) => {
                bail!("aucun journal pour {target} ; oasys native status liste les applications")
            }
            None => bail!("aucun journal : aucune application n'a démarré"),
        }
    }
    match print(layout, query, found) {
        // `oasys native logs | head`: the reader has what it wanted.
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        other => other,
    }
}

fn print(layout: &Layout, query: &LogQuery, found: Vec<(String, PathBuf)>) -> Result<()> {
    let oldest = query.since.map(|since| {
        // Nothing is older than 1970: a longer period asks for everything.
        utc(SystemTime::now()
            .checked_sub(since)
            .unwrap_or(SystemTime::UNIX_EPOCH))
    });
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    for (name, path) in found {
        let mut source = Source::open(&name, &path)?;
        let previous = path.with_extension("log.previous");
        if previous.is_file() {
            Source::open(&name, &previous)?.read(&mut entries)?;
        }
        source.read(&mut entries)?;
        sources.push(source);
    }
    entries.retain(|entry| query.matches(entry, oldest.as_deref()));
    // Stable: the lines of an application written at the same instant keep their order.
    entries.sort_by(|a, b| a.time.cmp(&b.time));
    entries.drain(..entries.len().saturating_sub(query.lines));

    let mut out = BufWriter::new(std::io::stdout().lock());
    write_entries(&mut out, &entries)?;
    if !query.follow {
        return Ok(());
    }
    loop {
        std::thread::sleep(POLL);
        for (name, path) in query.find(layout)? {
            if !sources.iter().any(|source| source.name == name) {
                sources.push(Source::open(&name, &path)?);
            }
        }
        let mut entries = Vec::new();
        for source in &mut sources {
            source.poll(&mut entries)?;
        }
        entries.retain(|entry| query.matches(entry, None));
        entries.sort_by(|a, b| a.time.cmp(&b.time));
        write_entries(&mut out, &entries)?;
    }
}

fn write_entries(out: &mut impl Write, entries: &[Entry]) -> std::io::Result<()> {
    for entry in entries {
        let time = seconds(&entry.time).map_or_else(|| entry.time.clone(), local_time);
        writeln!(out, "{time} {} | {}", entry.source, entry.message)?;
    }
    out.flush()
}

/// `2026-12-24T14:36:14`, comparable with the times of the logs.
fn utc(time: SystemTime) -> String {
    let time = OffsetDateTime::from(time);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    )
}

/// Seconds since 1970 of a time in the logs.
fn seconds(time: &str) -> Option<i64> {
    let part = |range: std::ops::Range<usize>| time.get(range)?.parse::<u8>().ok();
    let date = Date::from_calendar_date(
        time.get(0..4)?.parse().ok()?,
        Month::try_from(part(5..7)?).ok()?,
        part(8..10)?,
    )
    .ok()?;
    let time = date
        .with_hms(part(11..13)?, part(14..16)?, part(17..19)?)
        .ok()?;
    Some(time.assume_utc().unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(entries: &mut Vec<Entry>) -> Vec<String> {
        entries.drain(..).map(|entry| entry.message).collect()
    }

    #[test]
    fn lines_are_read_once_and_whole_across_a_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("0.log");
        let mut entries = Vec::new();
        std::fs::write(
            &path,
            "2026-12-24T14:00:00.000000000Z stdout P long\n2026-12-24T14:00:01.000000000Z stdout F er\n2026-12-24T14:00:02.000000000Z stderr F \u{1b}[31mre",
        )
        .unwrap();
        let mut source = Source::open("demo-dev/api", &path).unwrap();
        source.read(&mut entries).unwrap();
        assert_eq!(entries[0].time, "2026-12-24T14:00:00.000000000Z");
        assert_eq!(messages(&mut entries), ["longer"]);

        let mut file = File::options().append(true).open(&path).unwrap();
        file.write_all(b"d\n").unwrap();
        std::fs::rename(&path, dir.path().join("0.log.previous")).unwrap();
        std::fs::write(&path, "2026-12-24T14:00:03.000000000Z stdout F after\n").unwrap();
        source.poll(&mut entries).unwrap();
        assert_eq!(messages(&mut entries), ["red", "after"]);
        source.poll(&mut entries).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn entries_are_filtered_by_age_and_text() {
        let query = LogQuery {
            target: None,
            since: None,
            grep: Some("ERROR".into()),
            lines: 10,
            follow: false,
        };
        let entry = Entry {
            time: "2026-12-24T14:36:14.123456789Z".into(),
            source: "demo-dev/api".into(),
            message: "an Error".into(),
        };
        assert!(query.matches(&entry, None));
        assert!(query.matches(&entry, Some("2026-12-24T14:36:14")));
        assert!(!query.matches(&entry, Some("2026-12-24T14:36:15")));
        assert_eq!(seconds(&entry.time), Some(1_798_122_974));
        assert_eq!(
            utc(SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_122_974)),
            "2026-12-24T14:36:14"
        );
        assert_eq!(seconds("hier"), None);
    }
}
