//! `oasys watch` : journaux, métriques et état du cluster en direct, avec notification macOS des
//! erreurs. Dans un terminal, un panneau d'état reste fixé en bas et les journaux défilent
//! au-dessus (région de défilement VT100) : l'historique et la recherche du terminal restent
//! utilisables. Vers un fichier ou un tube, la sortie est une suite de lignes sans couleur.

use crate::engine::{
    ApiState, Engine, ObserveRequest, Observers, PodHealth, PodState, PodUsage, Snapshot,
};
use crate::watch_alerts::{Alert, AlertQueue, notify, transitions};
use crate::watch_logs::{Level, LogFilter, LogLine, sanitize};
use anyhow::{Context, Result};
use std::collections::VecDeque;
use std::io::{ErrorKind, IsTerminal, Write};
use std::time::{Duration, Instant};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";
/// Couleurs des noms de source, hors rouge et jaune réservés aux niveaux.
const SOURCE_COLORS: [&str; 6] = [
    "\x1b[36m", "\x1b[34m", "\x1b[35m", "\x1b[96m", "\x1b[94m", "\x1b[95m",
];
const LOG_BATCH: usize = 512;
const ERROR_WINDOW: Duration = Duration::from_secs(60);
const SHOWN_PROBLEMS: usize = 5;
const SHOWN_CONSUMERS: usize = 4;
/// Lignes laissées aux journaux dans un petit terminal.
const MIN_LOG_ROWS: usize = 5;

pub struct WatchOptions {
    pub filter: LogFilter,
    pub level: Level,
    pub history: usize,
    pub interval: Duration,
    pub notify: bool,
}

/// Heure locale `HH:MM:SS`.
fn clock() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as libc::time_t);
    let local = local(now);
    format!(
        "{:02}:{:02}:{:02}",
        local.tm_hour, local.tm_min, local.tm_sec
    )
}

/// Date et heure locales `JJ/MM HH:MM:SS` d'un instant en secondes depuis 1970.
pub fn local_time(instant: i64) -> String {
    let local = local(instant);
    format!(
        "{:02}/{:02} {:02}:{:02}:{:02}",
        local.tm_mday,
        local.tm_mon + 1,
        local.tm_hour,
        local.tm_min,
        local.tm_sec
    )
}

fn local(instant: libc::time_t) -> libc::tm {
    // SAFETY: `tm` est une structure C d'entiers et d'un pointeur, valide à zéro ; localtime_r
    // n'écrit que dans ce tampon et ne garde aucun des deux pointeurs.
    unsafe {
        let mut local: libc::tm = std::mem::zeroed();
        libc::localtime_r(&instant, &mut local);
        local
    }
}

/// Lignes et colonnes du terminal.
fn terminal_size() -> Option<(usize, usize)> {
    // SAFETY: TIOCGWINSZ remplit la structure winsize passée, valide à zéro.
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        (libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0).then_some(size)
    }?;
    (size.ws_row > 0 && size.ws_col > 0).then_some((size.ws_row.into(), size.ws_col.into()))
}

/// Coupe à `width` colonnes sans compter ni casser les séquences de couleur.
fn clip(text: &str, width: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut columns = 0;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            for c in chars.by_ref() {
                out.push(c);
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if columns < width {
            out.push(c);
            columns += 1;
        }
    }
    out
}

fn source_color(source: &str) -> &'static str {
    let sum: usize = source.bytes().map(usize::from).sum();
    SOURCE_COLORS[sum % SOURCE_COLORS.len()]
}

fn gib(bytes: u64) -> String {
    format!("{:.1} Gio", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

fn mib(bytes: u64) -> String {
    format!("{} Mio", bytes / (1024 * 1024))
}

/// Ligne de journal prête à afficher, colorée selon la source et le niveau.
fn render_line(line: &LogLine, time: &str) -> String {
    let (mark, color) = match line.level {
        Level::Error => ("E", RED),
        Level::Warn => ("W", YELLOW),
        Level::Info => ("I", ""),
        Level::Debug => ("D", DIM),
    };
    let time = if line.replayed { "   avant" } else { time };
    format!(
        "{DIM}{time}{RESET} {color}{mark}{RESET} {}{}{RESET} {color}{}{RESET}",
        source_color(&line.source),
        line.source,
        line.message
    )
}

fn process_summary(processes: &[(String, bool)]) -> String {
    processes
        .iter()
        .map(|(name, alive)| {
            if *alive {
                format!("{GREEN}●{RESET} {name}")
            } else {
                format!("{RED}✖ {name} arrêté{RESET}")
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}

fn cluster_summary(snapshot: &Snapshot) -> String {
    let api = match &snapshot.api {
        ApiState::Unknown => format!("{YELLOW}● API …{RESET}"),
        ApiState::Up => format!("{GREEN}●{RESET} API"),
        ApiState::Down(error) => format!("{RED}✖ API injoignable{RESET} {DIM}({error}){RESET}"),
    };
    let nodes = snapshot.nodes.iter().map(|(name, ready)| {
        if *ready {
            format!("{GREEN}●{RESET} {name} Ready")
        } else {
            format!("{RED}✖ {name} NotReady{RESET}")
        }
    });
    let count = |health| {
        snapshot
            .pods
            .iter()
            .filter(|pod| pod.health == health)
            .count()
    };
    let mut pods = format!(
        "pods {}/{} prêts",
        count(PodHealth::Ready),
        snapshot.pods.len()
    );
    for (health, color, label) in [
        (PodHealth::Pending, YELLOW, "en attente"),
        (PodHealth::Failing, RED, "en échec"),
    ] {
        match count(health) {
            0 => {}
            n => pods.push_str(&format!(", {color}{n} {label}{RESET}")),
        }
    }
    std::iter::once(api)
        .chain(nodes)
        .chain(std::iter::once(pods))
        .collect::<Vec<_>>()
        .join("  ")
}

fn usage_summary(usage: Option<&[PodUsage]>) -> String {
    let Some(pods) = usage else {
        return format!("{YELLOW}métriques indisponibles (oasys-cri :9465){RESET}");
    };
    let mut parts = Vec::new();
    if pods.iter().any(|pod| pod.cpu.is_some()) {
        let cores: f64 = pods.iter().filter_map(|pod| pod.cpu).sum();
        parts.push(format!("CPU {cores:.2} cœurs"));
    }
    let configured: u64 = pods.iter().map(|pod| pod.configured_memory).sum();
    let measured: u64 = pods.iter().filter_map(|pod| pod.memory).sum();
    parts.push(if measured > 0 {
        format!("RAM {} / {} attribués", gib(measured), gib(configured))
    } else {
        format!("RAM {} attribués", gib(configured))
    });
    if pods.iter().any(|pod| pod.watts.is_some()) {
        let watts: f64 = pods.iter().filter_map(|pod| pod.watts).sum();
        parts.push(format!("{watts:.1} W"));
    }
    parts.push(format!("{} pod-vms", pods.len()));
    parts.join("  ")
}

fn consumer_line(pod: &PodUsage) -> String {
    let cpu = pod.cpu.map_or("–".into(), |cpu| format!("{cpu:.2} cœurs"));
    let memory = match pod.memory {
        Some(used) if pod.configured_memory == 0 => mib(used),
        Some(used) => format!("{} / {}", mib(used), mib(pod.configured_memory)),
        None => format!("{} attribués", mib(pod.configured_memory)),
    };
    let watts = pod
        .watts
        .map(|watts| format!("  {watts:.1} W"))
        .unwrap_or_default();
    format!("  {cpu:>12}  {memory:>19}{watts}  {}", pod.name)
}

fn problem_line(pod: &PodState) -> String {
    let (mark, color) = match pod.health {
        PodHealth::Failing => ("✖", RED),
        _ => ("◌", YELLOW),
    };
    format!(
        "  {color}{mark} {} — {}{RESET}  {DIM}{} redémarrage(s){RESET}",
        pod.name, pod.reason, pod.restarts
    )
}

/// Vue courante : dernier relevé, erreurs récentes et dernière alerte.
struct View {
    snapshot: Option<Snapshot>,
    errors: VecDeque<Instant>,
    last_alert: Option<(String, Alert)>,
    notify: bool,
}

impl View {
    fn errors_per_minute(&mut self, now: Instant) -> usize {
        while self
            .errors
            .front()
            .is_some_and(|at| now.duration_since(*at) > ERROR_WINDOW)
        {
            self.errors.pop_front();
        }
        self.errors.len()
    }

    /// Lignes du panneau, de la plus importante à la moins importante : un petit terminal coupe
    /// la fin.
    fn panel(&mut self, now: Instant) -> Vec<String> {
        let notifications = if self.notify { "actives" } else { "coupées" };
        let mut lines = vec![format!(
            "{BOLD}── oasys watch ── {} ── notifications {notifications} ── Ctrl-C pour quitter ──{RESET}",
            clock()
        )];
        let errors = self.errors_per_minute(now);
        let Some(snapshot) = &self.snapshot else {
            lines.push(format!("{DIM}premier relevé en cours…{RESET}"));
            return lines;
        };
        lines.push(cluster_summary(snapshot));
        lines.push(process_summary(&snapshot.processes));
        let error_color = if errors > 0 { RED } else { GREEN };
        lines.push(format!(
            "{}  {error_color}{errors} erreur(s)/min{RESET}",
            usage_summary(snapshot.usage.as_deref())
        ));
        if let Some((time, alert)) = &self.last_alert {
            let color = if alert.level == Level::Error {
                RED
            } else {
                GREEN
            };
            lines.push(format!(
                "dernière alerte {time} : {color}{} — {}{RESET}",
                alert.source, alert.message
            ));
        }
        let mut problems: Vec<&PodState> = snapshot
            .pods
            .iter()
            .filter(|pod| pod.health != PodHealth::Ready)
            .collect();
        problems.sort_by_key(|pod| (pod.health != PodHealth::Failing, pod.name.clone()));
        lines.extend(
            problems
                .iter()
                .take(SHOWN_PROBLEMS)
                .map(|pod| problem_line(pod)),
        );
        if problems.len() > SHOWN_PROBLEMS {
            lines.push(format!(
                "  {DIM}… et {} autre(s) pod(s) non prêt(s){RESET}",
                problems.len() - SHOWN_PROBLEMS
            ));
        }
        if let Some(pods) = &snapshot.usage {
            lines.extend(pods.iter().take(SHOWN_CONSUMERS).map(consumer_line));
        }
        lines
    }
}

/// Sortie de la commande : terminal avec panneau fixe, ou flux de lignes.
enum Screen {
    Panel {
        rows: usize,
        columns: usize,
        /// Hauteur du panneau ; les journaux défilent dans les lignes au-dessus.
        height: usize,
    },
    Stream,
}

impl Screen {
    fn open() -> Self {
        match terminal_size() {
            Some((rows, columns)) if std::io::stdout().is_terminal() => Screen::Panel {
                rows,
                columns,
                height: 0,
            },
            _ => Screen::Stream,
        }
    }

    /// Réserve `height` lignes en bas. Les lignes de journal déjà affichées à cet endroit sont
    /// d'abord poussées vers le haut.
    fn reserve(&mut self, wanted: usize, out: &mut String) {
        let Screen::Panel { rows, height, .. } = self else {
            return;
        };
        let wanted = wanted.min(rows.saturating_sub(MIN_LOG_ROWS)).max(1);
        if wanted == *height {
            return;
        }
        let top = *rows - *height;
        if wanted > *height {
            out.push_str(&format!("\x1b[{top};1H"));
            out.push_str(&"\n".repeat(wanted - *height));
        }
        // Efface l'ancien panneau, ou la place libérée au-dessus du nouveau.
        for row in (*rows - wanted.max(*height) + 1)..=*rows {
            if *height > 0 || row > *rows - wanted {
                out.push_str(&format!("\x1b[{row};1H\x1b[2K"));
            }
        }
        *height = wanted;
        out.push_str(&format!("\x1b[1;{}r", *rows - wanted));
    }

    fn draw(&mut self, panel: &[String]) -> std::io::Result<()> {
        let mut out = String::new();
        self.reserve(panel.len(), &mut out);
        let Screen::Panel {
            rows,
            columns,
            height,
        } = self
        else {
            return Ok(());
        };
        out.push_str("\x1b[?25l");
        for index in 0..*height {
            let text = panel.get(index).map_or("", String::as_str);
            out.push_str(&format!(
                "\x1b[{};1H\x1b[2K{}{RESET}",
                *rows - *height + 1 + index,
                clip(text, *columns)
            ));
        }
        write_all(&out)
    }

    fn print(&self, lines: &[LogLine]) -> std::io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let time = clock();
        let mut out = String::new();
        match self {
            Screen::Panel { rows, height, .. } => {
                out.push_str(&format!("\x1b[{};1H", rows - height));
                for line in lines {
                    out.push('\n');
                    out.push_str(&render_line(line, &time));
                }
            }
            Screen::Stream => {
                for line in lines {
                    out.push_str(&sanitize(&render_line(line, &time)));
                    out.push('\n');
                }
            }
        }
        write_all(&out)
    }

    /// Nouvelle taille de fenêtre : le panneau est redessiné entièrement.
    fn resize(&mut self) -> std::io::Result<()> {
        let (
            Screen::Panel {
                rows,
                columns,
                height,
            },
            Some((new_rows, new_columns)),
        ) = (&mut *self, terminal_size())
        else {
            return Ok(());
        };
        let top = new_rows.saturating_sub(*height) + 1;
        *rows = new_rows;
        *columns = new_columns;
        *height = 0;
        write_all(&format!("\x1b[r\x1b[{top};1H\x1b[J"))
    }
}

impl Drop for Screen {
    /// Rend le terminal : région de défilement entière, panneau effacé, curseur visible.
    fn drop(&mut self) {
        if let Screen::Panel { rows, height, .. } = self {
            let top = *rows - *height + 1;
            // Terminal déjà fermé : il n'y a plus rien à restaurer.
            let _ = write_all(&format!("\x1b[r\x1b[{top};1H\x1b[J\x1b[?25h"));
        }
    }
}

fn write_all(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

struct Watcher {
    screen: Screen,
    view: View,
    alerts: AlertQueue,
    level: Level,
    /// Échecs d'envoi de notification, affichés dans les journaux.
    failures: mpsc::Sender<LogLine>,
}

impl Watcher {
    fn alert(&mut self, alert: Alert, now: Instant) {
        if self.alerts.push(alert.clone(), now) {
            self.view.last_alert = Some((clock(), alert));
        }
    }

    fn on_logs(&mut self, mut lines: Vec<LogLine>, now: Instant) -> std::io::Result<()> {
        for line in &lines {
            if let Some(alert) = Alert::from_log(line) {
                self.view.errors.push_back(now);
                self.alert(alert, now);
            }
        }
        lines.retain(|line| line.level >= self.level);
        self.screen.print(&lines)
    }

    fn on_snapshot(&mut self, snapshot: Snapshot, now: Instant) -> std::io::Result<()> {
        let mut lines: Vec<LogLine> = snapshot
            .warnings
            .iter()
            .map(|(object, message)| LogLine {
                source: format!("événement {object}"),
                level: Level::Warn,
                message: sanitize(message),
                replayed: false,
            })
            .collect();
        let changes = match &self.view.snapshot {
            Some(previous) => transitions(previous, &snapshot),
            None => Vec::new(),
        };
        for alert in changes {
            lines.push(LogLine {
                source: format!("état {}", alert.source),
                level: alert.level,
                message: alert.message.clone(),
                replayed: false,
            });
            self.alert(alert, now);
        }
        lines.retain(|line| line.level >= self.level);
        self.screen.print(&lines)?;

        if let Screen::Stream = self.screen {
            let summary = |snapshot: &Snapshot| sanitize(&cluster_summary(snapshot));
            let current = summary(&snapshot);
            if self.view.snapshot.as_ref().map(summary).as_deref() != Some(&current) {
                let usage = sanitize(&usage_summary(snapshot.usage.as_deref()));
                write_all(&format!("{} = {current}  {usage}\n", clock()))?;
            }
        }
        self.view.snapshot = Some(snapshot);
        Ok(())
    }

    fn on_tick(&mut self, now: Instant) -> std::io::Result<()> {
        if let Some(notification) = self.alerts.take(now)
            && self.view.notify
        {
            let failures = self.failures.clone();
            tokio::spawn(async move {
                if let Err(error) = notify(notification).await {
                    // Canal fermé : la commande se termine, l'échec n'intéresse plus personne.
                    let _ = failures
                        .send(LogLine {
                            source: "oasys watch".into(),
                            level: Level::Warn,
                            message: format!("notification impossible : {error:#}"),
                            replayed: false,
                        })
                        .await;
                }
            });
        }
        let panel = self.view.panel(now);
        self.screen.draw(&panel)
    }
}

pub fn watch(engine: &dyn Engine, options: WatchOptions) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("runtime Tokio")?;
    let result = runtime.block_on(follow(engine, options));
    match result {
        // `oasys watch | head` : la fin du lecteur est une fin normale.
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

async fn follow(engine: &dyn Engine, options: WatchOptions) -> Result<()> {
    let (log_sender, mut logs) = mpsc::channel(4096);
    let (snapshot_sender, mut snapshots) = mpsc::channel(1);
    let failures = log_sender.clone();
    engine.observe(
        ObserveRequest {
            filter: options.filter,
            history: options.history,
            interval: options.interval,
        },
        Observers {
            logs: log_sender,
            snapshots: snapshot_sender,
        },
    )?;

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let mut resized = signal(SignalKind::window_change())?;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut watcher = Watcher {
        screen: Screen::open(),
        view: View {
            snapshot: None,
            errors: VecDeque::new(),
            last_alert: None,
            notify: options.notify,
        },
        alerts: AlertQueue::default(),
        level: options.level,
        failures,
    };
    let mut batch = Vec::with_capacity(LOG_BATCH);
    loop {
        tokio::select! {
            // Signaux et panneau d'abord : un flot de journaux ne doit pas les retarder.
            biased;
            _ = interrupt.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            _ = hangup.recv() => return Ok(()),
            _ = resized.recv() => {
                watcher.screen.resize()?;
                watcher.on_tick(Instant::now())?;
            }
            _ = tick.tick() => watcher.on_tick(Instant::now())?,
            Some(snapshot) = snapshots.recv() => {
                watcher.on_snapshot(snapshot, Instant::now())?;
                watcher.on_tick(Instant::now())?;
            }
            _ = logs.recv_many(&mut batch, LOG_BATCH) => {
                watcher.on_logs(std::mem::take(&mut batch), Instant::now())?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_counts_columns_and_keeps_colors() {
        assert_eq!(clip("\x1b[31mabcdef\x1b[0m", 3), "\x1b[31mabc\x1b[0m");
        assert_eq!(clip("é●x", 2), "é●");
        assert_eq!(clip("ab", 10), "ab");
    }

    #[test]
    fn panel_shows_failures_before_consumers() {
        let pod = |name: &str, health, reason: &str| PodState {
            name: name.into(),
            health,
            reason: reason.into(),
            restarts: 3,
        };
        let mut view = View {
            snapshot: Some(Snapshot {
                processes: vec![("oasys-vmd".into(), true), ("oasys-cri".into(), false)],
                api: ApiState::Up,
                nodes: vec![("oasys-node".into(), true)],
                pods: vec![
                    pod("a/attend", PodHealth::Pending, "Pending, 0/1 prêt"),
                    pod("b/dex", PodHealth::Failing, "CrashLoopBackOff"),
                    pod("c/ok", PodHealth::Ready, "Running"),
                ],
                usage: Some(vec![PodUsage {
                    name: "c/ok".into(),
                    cpu: Some(0.5),
                    watts: None,
                    memory: Some(256 * 1024 * 1024),
                    configured_memory: 1024 * 1024 * 1024,
                }]),
                warnings: vec![],
            }),
            errors: VecDeque::from([Instant::now()]),
            last_alert: None,
            notify: true,
        };
        let panel: Vec<String> = view
            .panel(Instant::now())
            .iter()
            .map(|line| sanitize(line))
            .collect();
        assert_eq!(
            panel[1],
            "● API  ● oasys-node Ready  pods 1/3 prêts, 1 en attente, 1 en échec"
        );
        assert_eq!(panel[2], "● oasys-vmd  ✖ oasys-cri arrêté");
        assert_eq!(
            panel[3],
            "CPU 0.50 cœurs  RAM 0.2 Gio / 1.0 Gio attribués  1 pod-vms  1 erreur(s)/min"
        );
        assert!(panel[4].starts_with("  ✖ b/dex — CrashLoopBackOff"));
        assert!(panel[5].starts_with("  ◌ a/attend"));
        assert!(panel[6].ends_with("256 Mio / 1024 Mio  c/ok"));
    }
}
