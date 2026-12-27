//! Journaux d'`oasys watch` : suivi des fichiers de `~/.oasys` (démons, agents launchd, VM
//! d'infrastructure, conteneurs) et reconnaissance du niveau de chaque ligne. Tout est lu sur le
//! disque du Mac : le suivi continue quand l'API Kubernetes ne répond plus.

use crate::state::OasysPaths;
use clap::ValueEnum;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

const READ_INTERVAL: Duration = Duration::from_millis(250);
const DISCOVER_INTERVAL: Duration = Duration::from_secs(1);
/// Octets lus par fichier et par tour : un conteneur bavard ne bloque pas les autres.
const READ_CHUNK: u64 = 1024 * 1024;
/// Fin de fichier relue pour retrouver les dernières lignes au démarrage.
const HISTORY_WINDOW: u64 = 64 * 1024;
const MAX_MESSAGE_CHARS: usize = 1000;

/// Journaux de `~/.oasys/cri/logs`.
const CLUSTER_LOGS: [&str; 6] = [
    "oasys-vmd",
    "oasys-cri",
    "oasys-csi",
    "oasys-csi-registration",
    "oasys-cp",
    "oasys-node",
];
/// Journaux des agents launchd, dans `~/.oasys/logs`.
const AGENT_LOGS: [&str; 3] = ["registry", "cluster", "gateway"];
/// Cibles `tracing` qui journalisent en ERROR des échecs attendus, déjà filtrées par la CLI :
/// migrations idempotentes de liliadb et attentes de connexion à l'API.
const EXPECTED_FAILURE_TARGETS: [&str; 2] = ["sqlite", "kube_client::client::builder"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub source: String,
    pub level: Level,
    pub message: String,
    /// Ligne antérieure au lancement, affichée pour le contexte.
    pub replayed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    /// Namespaces suivis ; avec au moins un namespace, les journaux d'infrastructure sont exclus.
    pub namespaces: Vec<String>,
    /// Fragments de nom de source (`dex`, `oasys-cri`, `oasys-platform/`).
    pub sources: Vec<String>,
}

impl LogFilter {
    fn accepts(&self, namespace: Option<&str>, source: &str) -> bool {
        let namespace_ok = self.namespaces.is_empty()
            || namespace.is_some_and(|ns| self.namespaces.iter().any(|wanted| wanted == ns));
        namespace_ok
            && (self.sources.is_empty() || self.sources.iter().any(|part| source.contains(part)))
    }
}

/// Retire séquences ANSI et caractères de contrôle : un journal ne doit pas piloter le terminal.
pub fn sanitize(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => match chars.next() {
                Some('[') => {
                    for c in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    while let Some(c) = chars.next() {
                        if c == '\u{7}' || (c == '\u{1b}' && chars.next_if_eq(&'\\').is_some()) {
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn level_word(word: &str) -> Option<Level> {
    match word.to_ascii_uppercase().as_str() {
        "TRACE" | "TRC" | "DEBUG" | "DBG" => Some(Level::Debug),
        "INFO" | "INF" | "NOTICE" | "LOG" => Some(Level::Info),
        "WARN" | "WARNING" | "WRN" => Some(Level::Warn),
        "ERROR" | "ERR" | "EROR" | "FATAL" | "FTL" | "CRITICAL" | "CRIT" | "PANIC" | "EMERG" => {
            Some(Level::Error)
        }
        _ => None,
    }
}

/// Journal JSON : niveau (texte, ou nombre façon pino) et message.
fn classify_json(line: &str) -> Option<(Level, String)> {
    if !line.starts_with('{') {
        return None;
    }
    let entry: Value = serde_json::from_str(line).ok()?;
    let field = |names: &[&str]| names.iter().find_map(|name| entry.get(name));
    let mut level = match field(&["level", "severity", "lvl"]) {
        Some(Value::String(word)) => level_word(word),
        Some(Value::Number(number)) => number.as_u64().map(|n| match n {
            0..30 => Level::Debug,
            30..40 => Level::Info,
            40..50 => Level::Warn,
            _ => Level::Error,
        }),
        _ => None,
    }
    .unwrap_or(Level::Info);
    let text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let mut message = field(&["msg", "message"]).map(text)?;
    // CloudNativePG emballe les lignes de PostgreSQL dans un enregistrement de niveau info.
    if let Some(record) = entry.get("record") {
        if let Some(severity) = record.get("error_severity").and_then(Value::as_str) {
            level = level.max(level_word(severity).unwrap_or(Level::Info));
        }
        if let Some(inner) = record.get("message") {
            message = text(inner);
        }
    }
    if let Some(error) = field(&["error", "err"]).filter(|error| !error.is_null()) {
        message = format!("{message} : {}", text(error));
    }
    Some((level, message))
}

/// klog (`E1216 13:27:02.319874 …`). Kubelet et control plane y tracent chaque boucle en `I` :
/// ces lignes valent du détail.
fn classify_klog(line: &str) -> Option<Level> {
    let bytes = line.as_bytes();
    if bytes.len() < 6 || !bytes[1..5].iter().all(u8::is_ascii_digit) || bytes[5] != b' ' {
        return None;
    }
    match bytes[0] {
        b'I' => Some(Level::Debug),
        b'W' => Some(Level::Warn),
        b'E' | b'F' => Some(Level::Error),
        _ => None,
    }
}

fn classify_logfmt(line: &str) -> Option<Level> {
    line.split_whitespace().find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        matches!(key, "level" | "lvl" | "severity")
            .then(|| level_word(value.trim_matches('"')))
            .flatten()
    })
}

/// Niveau écrit en toutes lettres en tête de ligne : `… ERROR cible: …`, `[ERROR] …`,
/// `error: …`, `2026-12-16T14:26:43 info …`.
fn classify_words(line: &str) -> Option<Level> {
    let words: Vec<&str> = line.split_whitespace().take(6).collect();
    for (index, word) in words.iter().enumerate() {
        let bracketed = word.starts_with('[');
        let bare = word
            .trim_start_matches('[')
            .split(['[', ']', ':'])
            .next()
            .unwrap_or_default();
        let marked = bracketed
            || word.ends_with(':')
            || bare.chars().all(|c| c.is_ascii_uppercase())
            || (index == 1 && words[0].starts_with(|c: char| c.is_ascii_digit()));
        let Some(level) = level_word(bare).filter(|_| marked) else {
            continue;
        };
        let target = words.get(index + 1).map(|word| word.trim_end_matches(':'));
        if target.is_some_and(|target| EXPECTED_FAILURE_TARGETS.contains(&target)) {
            return Some(Level::Debug);
        }
        return Some(level);
    }
    None
}

/// Échec annoncé sans niveau : sorties de la CLI (`démarrage échoué : …`), panique de Rust.
fn announces_failure(line: &str) -> bool {
    let lower = line.to_lowercase();
    ["échoué", "incomplet", "arrêtée :", "erreur ", "panicked at"]
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Retire l'horodatage RFC 3339 de tête, remplacé à l'affichage par l'heure de réception.
fn without_timestamp(line: &str) -> &str {
    match line.split_once(' ') {
        Some((first, rest))
            if first.len() >= 19
                && first.starts_with(|c: char| c.is_ascii_digit())
                && first.as_bytes()[10] == b'T' =>
        {
            rest.trim_start()
        }
        _ => line,
    }
}

/// Message d'une ligne klog sans son en-tête (`E1216 13:27:02.319874  1 fichier.go:12] `).
fn without_klog_header(line: &str) -> &str {
    line.split_once("] ").map_or(line, |(_, message)| message)
}

/// Valeur d'un champ logfmt, entre guillemets ou non.
fn logfmt_field(line: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=");
    let value = match line.strip_prefix(&key[1..]) {
        Some(value) => value,
        None => &line[line.find(&key)? + key.len()..],
    };
    let Some(quoted) = value.strip_prefix('"') else {
        return value.split_whitespace().next().map(str::to_string);
    };
    let mut text = String::new();
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => text.extend(chars.next()),
            c => text.push(c),
        }
    }
    Some(text)
}

/// Texte court d'une ligne pour une alerte : `msg` et `err` d'une ligne logfmt, sinon la ligne.
pub fn summary(message: &str) -> String {
    let Some(text) = logfmt_field(message, "msg") else {
        return message.to_string();
    };
    match logfmt_field(message, "err").or_else(|| logfmt_field(message, "error")) {
        Some(error) => format!("{text} : {error}"),
        None => text,
    }
}

/// Niveau et message lisible d'une ligne déjà assainie.
pub fn classify(line: &str) -> (Level, String) {
    let line = line.trim();
    let (level, message) = classify_json(line).unwrap_or_else(|| {
        if let Some(level) = classify_klog(line) {
            return (level, without_klog_header(line).to_string());
        }
        // Journaux d'accès des sondes du kubelet : une ligne par pod toutes les quelques secondes.
        if line.contains("kube-probe/") {
            return (Level::Debug, without_timestamp(line).to_string());
        }
        let level = classify_logfmt(line)
            .or_else(|| classify_words(line))
            .unwrap_or(if announces_failure(line) {
                Level::Error
            } else {
                Level::Info
            });
        (level, without_timestamp(line).to_string())
    });
    if message.chars().count() > MAX_MESSAGE_CHARS {
        let cut: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
        return (level, format!("{cut}…"));
    }
    (level, message)
}

/// Enveloppe CRI `<date> <stdout|stderr> <F|P> <texte>` : texte, et `true` si la ligne continue.
pub fn split_cri(line: &str) -> Option<(&str, bool)> {
    let mut parts = line.splitn(4, ' ');
    let (_, stream, tag) = (parts.next()?, parts.next()?, parts.next()?);
    let text = parts.next().unwrap_or_default();
    match (stream, tag) {
        ("stdout" | "stderr", "F") => Some((text, false)),
        ("stdout" | "stderr", "P") => Some((text, true)),
        _ => None,
    }
}

/// Position de début des `lines` dernières lignes.
fn history_offset(path: &Path, size: u64, lines: usize) -> std::io::Result<u64> {
    if lines == 0 {
        return Ok(size);
    }
    let start = size.saturating_sub(HISTORY_WINDOW);
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut window = Vec::new();
    file.take(HISTORY_WINDOW).read_to_end(&mut window)?;
    let body = window.strip_suffix(b"\n").unwrap_or(&window);
    let cut = body
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, byte)| **byte == b'\n')
        .nth(lines - 1)
        .map(|(index, _)| index + 1);
    Ok(match cut {
        Some(index) => start + index as u64,
        None if start == 0 => 0,
        // Moins de lignes que demandé dans la fenêtre : la première est tronquée.
        None => body
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(size, |index| start + index as u64 + 1),
    })
}

struct Tail {
    source: String,
    offset: u64,
    inode: u64,
    /// Fin de ligne pas encore écrite.
    pending: Vec<u8>,
    /// Morceaux `P` d'une longue ligne CRI.
    partial: String,
    /// Position en deçà de laquelle les lignes précèdent le lancement.
    live_from: u64,
}

impl Tail {
    /// `history` : lignes passées à rejouer ; `None` pour un fichier apparu depuis le lancement.
    fn open(path: &Path, source: String, history: Option<usize>) -> std::io::Result<Self> {
        let metadata = std::fs::metadata(path)?;
        let (offset, live_from) = match history {
            Some(lines) => (history_offset(path, metadata.len(), lines)?, metadata.len()),
            None => (0, 0),
        };
        Ok(Self {
            source,
            offset,
            inode: metadata.ino(),
            pending: Vec::new(),
            partial: String::new(),
            live_from,
        })
    }

    fn read(&mut self, path: &Path) -> std::io::Result<Vec<LogLine>> {
        let metadata = std::fs::metadata(path)?;
        if metadata.ino() != self.inode || metadata.len() < self.offset {
            self.inode = metadata.ino();
            self.offset = 0;
            self.live_from = 0;
            self.pending.clear();
            self.partial.clear();
        }
        if metadata.len() == self.offset {
            return Ok(Vec::new());
        }
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        let mut position = self.offset - self.pending.len() as u64;
        let read = file.take(READ_CHUNK).read_to_end(&mut self.pending)?;
        self.offset += read as u64;

        let complete = match self.pending.iter().rposition(|byte| *byte == b'\n') {
            Some(end) => self.pending.drain(..=end).collect::<Vec<u8>>(),
            None if self.pending.len() as u64 >= READ_CHUNK => std::mem::take(&mut self.pending),
            None => return Ok(Vec::new()),
        };
        let mut lines = Vec::new();
        for raw in complete.split_inclusive(|byte| *byte == b'\n') {
            let replayed = position < self.live_from;
            position += raw.len() as u64;
            let text = String::from_utf8_lossy(raw);
            let text = text.trim_end_matches(['\n', '\r']);
            let text = match split_cri(text) {
                Some((text, true)) => {
                    self.partial.push_str(text);
                    continue;
                }
                Some((text, false)) => std::mem::take(&mut self.partial) + text,
                None => text.to_string(),
            };
            let clean = sanitize(&text);
            if clean.trim().is_empty() {
                continue;
            }
            let (level, message) = classify(&clean);
            lines.push(LogLine {
                source: self.source.clone(),
                level,
                message,
                replayed,
            });
        }
        Ok(lines)
    }
}

/// `<namespace>_<pod>_<uid>` et conteneur → namespace et nom de source.
fn pod_source(directory: &str, container: &str) -> Option<(String, String)> {
    let mut parts = directory.splitn(3, '_');
    let (namespace, pod, _uid) = (parts.next()?, parts.next()?, parts.next()?);
    let source = if pod.contains(container) {
        format!("{namespace}/{pod}")
    } else {
        format!("{namespace}/{pod}:{container}")
    };
    Some((namespace.to_string(), source))
}

fn directories(path: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Journal de l'instance la plus récente d'un conteneur (`<redémarrages>.log`).
fn latest_instance(container: &Path) -> Option<PathBuf> {
    std::fs::read_dir(container)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let instance: u32 = file_name(&path).strip_suffix(".log")?.parse().ok()?;
            Some((instance, path))
        })
        .max_by_key(|(instance, _)| *instance)
        .map(|(_, path)| path)
}

pub struct LogFollower {
    files: Vec<(PathBuf, String)>,
    pod_logs: PathBuf,
    filter: LogFilter,
    tails: HashMap<PathBuf, Tail>,
    /// Lignes rejouées par fichier au premier passage ; `None` ensuite.
    history: Option<usize>,
}

impl LogFollower {
    /// Journaux du cluster d'`oasys cri` et des agents launchd.
    pub fn cluster(paths: &OasysPaths, filter: LogFilter, history: usize) -> Self {
        let cluster = paths.root.join("cri/logs");
        let agents = paths.root.join("logs");
        let files = CLUSTER_LOGS
            .iter()
            .map(|name| (cluster.join(format!("{name}.log")), name.to_string()))
            .chain(
                AGENT_LOGS
                    .iter()
                    .map(|name| (agents.join(format!("{name}.log")), name.to_string())),
            );
        Self::new(files, paths.root.join("cri/pod-logs"), filter, history)
    }

    /// Suit `files` (chemin et nom de source) et les journaux de conteneurs de `pod_logs`, rangés
    /// comme par le kubelet : `<namespace>_<pod>_<uid>/<conteneur>/<n>.log`.
    pub fn new(
        files: impl IntoIterator<Item = (PathBuf, String)>,
        pod_logs: PathBuf,
        filter: LogFilter,
        history: usize,
    ) -> Self {
        let files = files
            .into_iter()
            .filter(|(_, source)| filter.accepts(None, source))
            .collect();
        Self {
            files,
            pod_logs,
            filter,
            tails: HashMap::new(),
            history: Some(history),
        }
    }

    fn discover(&mut self) {
        let mut found = self.files.clone();
        for pod in directories(&self.pod_logs) {
            for container in directories(&pod) {
                let Some((namespace, source)) =
                    pod_source(&file_name(&pod), &file_name(&container))
                else {
                    continue;
                };
                if self.filter.accepts(Some(&namespace), &source)
                    && let Some(path) = latest_instance(&container)
                {
                    found.push((path, source));
                }
            }
        }
        for (path, source) in found {
            if !self.tails.contains_key(&path)
                && let Ok(tail) = Tail::open(&path, source, self.history)
            {
                self.tails.insert(path, tail);
            }
        }
        self.history = None;
    }

    fn read(&mut self) -> Vec<LogLine> {
        let mut lines = Vec::new();
        self.tails.retain(|path, tail| match tail.read(path) {
            Ok(new) => {
                lines.extend(new);
                true
            }
            // Fichier supprimé (pod effacé) ou illisible : repris par `discover` s'il revient.
            Err(_) => false,
        });
        lines
    }

    /// Suit les journaux jusqu'à la fermeture du canal.
    pub fn run(mut self, sender: &Sender<LogLine>) {
        let mut next_discovery = Instant::now();
        while !sender.is_closed() {
            if Instant::now() >= next_discovery {
                self.discover();
                next_discovery = Instant::now() + DISCOVER_INTERVAL;
            }
            for line in self.read() {
                if sender.blocking_send(line).is_err() {
                    return;
                }
            }
            std::thread::sleep(READ_INTERVAL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn level(line: &str) -> Level {
        classify(&sanitize(line)).0
    }

    #[test]
    fn levels_are_read_from_every_format_in_the_cluster() {
        for (line, expected) in [
            (
                "E1216 13:27:02.699204       1 remote_runtime.go:569] \"failed\"",
                Level::Error,
            ),
            (
                "I1216 13:27:02.045642       1 kubelet.go:2826] \"SyncLoop\"",
                Level::Debug,
            ),
            (
                "time=2026-12-16T13:28:24.641Z level=ERROR msg=\"Failed\"",
                Level::Error,
            ),
            (
                "level=warn ts=2026-12-16T13:28:08Z msg=gRPC err=\"rpc error\"",
                Level::Warn,
            ),
            (
                "2026-12-16T13:27:36.554Z\tinfo\tretry_sender.go:138\tExporting failed.",
                Level::Info,
            ),
            ("Dec 16 13:27:47 INF SCIM sync completed", Level::Info),
            (
                "[ERROR] plugin/errors: 2 dex.oasys. A: timeout",
                Level::Error,
            ),
            (
                "2026-12-16T14:26:58+0100 warning oasys-vmd.data-disks: réparé",
                Level::Warn,
            ),
            (
                "\u{1b}[2m2026-12-16T13:26:57Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m oasys_csi: prêt",
                Level::Info,
            ),
            ("error[E0425]: cannot find value `x`", Level::Error),
            ("   Compiling thiserror v2.0.17", Level::Info),
            ("{\"level\":50,\"msg\":\"boom\"}", Level::Error),
            (
                "démarrage échoué : oasys-vmd — nouvel essai dans 30 s",
                Level::Error,
            ),
            ("GET /error/404 HTTP/1.1 200", Level::Info),
        ] {
            assert_eq!(level(line), expected, "{line}");
        }
    }

    #[test]
    fn alert_text_keeps_the_message_not_the_envelope() {
        let (_, klog) = classify(
            "E1216 13:35:12.862582       1 reflector.go:227] \"Failed to watch\" err=\"forbidden\"",
        );
        assert_eq!(klog, "\"Failed to watch\" err=\"forbidden\"");
        assert_eq!(
            summary(r#"time=2026 level=ERROR msg="scrape \"x\" failed" pool=a err="bad type""#),
            "scrape \"x\" failed : bad type"
        );
        assert_eq!(summary("msg=gRPC level=error"), "gRPC");
        assert_eq!(summary("plain text"), "plain text");
        assert_eq!(
            level("10.0.0.1 - [x] GET \"/ping\" \"kube-probe/1.36\" 200"),
            Level::Debug
        );
    }

    #[test]
    fn expected_failures_of_libraries_are_not_errors() {
        assert_eq!(
            level("2026-12-16T13:26:53Z ERROR sqlite: duplicate column name: check_expr"),
            Level::Debug
        );
        assert_eq!(
            level("2026-12-16T11:53:14Z ERROR kube_client::client::builder: failed"),
            Level::Debug
        );
    }

    #[test]
    fn postgres_severity_wins_over_its_json_envelope() {
        let (level, message) = classify(
            r#"{"level":"info","msg":"record","record":{"error_severity":"FATAL","message":"role \"x\" does not exist"}}"#,
        );
        assert_eq!(level, Level::Error);
        assert_eq!(message, "role \"x\" does not exist");
    }

    #[test]
    fn control_sequences_never_reach_the_terminal() {
        assert_eq!(
            sanitize("a\u{1b}[2J\u{1b}]0;titre\u{7}b\u{1b}]8;;x\u{1b}\\c\r\u{8}d"),
            "abcd"
        );
    }

    #[test]
    fn tail_replays_history_then_follows_and_survives_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("0.log");
        std::fs::write(&path, "un\ndeux\ntrois\n").unwrap();
        let mut tail = Tail::open(&path, "s".into(), Some(2)).unwrap();
        let replayed = tail.read(&path).unwrap();
        assert_eq!(
            replayed
                .iter()
                .map(|line| (line.message.as_str(), line.replayed))
                .collect::<Vec<_>>(),
            [("deux", true), ("trois", true)]
        );

        let mut file = File::options().append(true).open(&path).unwrap();
        write!(file, "qua").unwrap();
        assert!(tail.read(&path).unwrap().is_empty());
        writeln!(file, "tre").unwrap();
        let live = tail.read(&path).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].message, "quatre");
        assert!(!live[0].replayed);

        std::fs::rename(&path, dir.path().join("0.log.1")).unwrap();
        std::fs::write(&path, "après rotation, plus long que l'ancien fichier\n").unwrap();
        assert_eq!(tail.read(&path).unwrap().len(), 1);
    }

    #[test]
    fn partial_cri_lines_are_joined() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("0.log");
        std::fs::write(
            &path,
            "2026-12-16T13:27:04Z stderr P level=err\n2026-12-16T13:27:04Z stderr F or msg=x\n",
        )
        .unwrap();
        let lines = Tail::open(&path, "s".into(), None)
            .unwrap()
            .read(&path)
            .unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].level, Level::Error);
    }

    #[test]
    fn follower_filters_and_switches_to_the_restarted_container() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: dir.path().to_path_buf(),
        };
        let container = dir.path().join("cri/pod-logs/auth_dex-1_uid/dex");
        std::fs::create_dir_all(&container).unwrap();
        std::fs::create_dir_all(dir.path().join("cri/logs")).unwrap();
        std::fs::write(dir.path().join("cri/logs/oasys-cri.log"), "infra\n").unwrap();
        std::fs::write(container.join("1.log"), "ancien\n").unwrap();
        let filter = LogFilter {
            namespaces: vec!["auth".into()],
            sources: vec![],
        };
        let mut follower = LogFollower::cluster(&paths, filter, 0);
        follower.discover();
        assert!(follower.read().is_empty());
        std::fs::write(container.join("2.log"), "nouveau\n").unwrap();
        follower.discover();
        let lines = follower.read();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].source, "auth/dex-1");
        assert_eq!(lines[0].message, "nouveau");
        assert!(!lines[0].replayed);
    }
}
