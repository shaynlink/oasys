//! Alertes d'`oasys watch` : changements d'état du cluster et erreurs des journaux, regroupés en
//! notifications macOS. Une même alerte n'est pas répétée avant son délai, et les alertes d'une
//! rafale partent en une seule notification.

use crate::watch_logs::{Level, LogLine, summary};
use crate::watch_state::{ApiState, PodHealth, Snapshot};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::process::Command;

const STATE_COOLDOWN: Duration = Duration::from_secs(2 * 60);
const LOG_COOLDOWN: Duration = Duration::from_secs(10 * 60);
/// Écart minimal entre deux notifications ; les alertes reçues entre-temps sont regroupées.
const FLUSH_INTERVAL: Duration = Duration::from_secs(15);
const SHOWN_ALERTS: usize = 3;
const MAX_LINE_CHARS: usize = 140;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    /// Deux alertes de même clé sont la même alerte.
    key: String,
    pub level: Level,
    pub source: String,
    pub message: String,
    cooldown: Duration,
}

impl Alert {
    fn state(level: Level, source: &str, message: String) -> Self {
        Self {
            key: format!("état {source} {level:?}"),
            level,
            source: source.to_string(),
            message,
            cooldown: STATE_COOLDOWN,
        }
    }

    /// Alerte d'une ligne d'erreur nouvelle ; les identifiants et nombres n'en changent pas la clé.
    pub fn from_log(line: &LogLine) -> Option<Self> {
        if line.level != Level::Error || line.replayed {
            return None;
        }
        let message = summary(&line.message);
        Some(Self {
            key: format!("{} {}", line.source, signature(&message)),
            level: Level::Error,
            source: line.source.clone(),
            message,
            cooldown: LOG_COOLDOWN,
        })
    }
}

/// Début du message sans les mots qui contiennent un chiffre (dates, UID, adresses, durées).
fn signature(message: &str) -> String {
    message
        .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '.'))
        .filter(|word| !word.is_empty() && !word.contains(|c: char| c.is_ascii_digit()))
        .take(12)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Alertes nées entre deux relevés : processus, API, nœuds, pods en échec et redémarrages.
pub fn transitions(previous: &Snapshot, current: &Snapshot) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let mut up_or_down =
        |before: &[(String, bool)], now: &[(String, bool)], up: &str, down: &str| {
            for (name, alive) in now {
                match before.iter().find(|(other, _)| other == name) {
                    Some((_, was)) if was == alive => {}
                    Some(_) if *alive => alerts.push(Alert::state(Level::Info, name, up.into())),
                    None if *alive => {}
                    _ => alerts.push(Alert::state(Level::Error, name, down.into())),
                }
            }
        };
    up_or_down(
        &previous.processes,
        &current.processes,
        "redémarré",
        "arrêté",
    );
    up_or_down(
        &previous.nodes,
        &current.nodes,
        "nœud Ready",
        "nœud NotReady",
    );

    match (&previous.api, &current.api) {
        (ApiState::Down(_), ApiState::Down(_)) => {}
        (_, ApiState::Down(error)) => alerts.push(Alert::state(
            Level::Error,
            "API Kubernetes",
            format!("injoignable : {error}"),
        )),
        (ApiState::Down(_), ApiState::Up) => alerts.push(Alert::state(
            Level::Info,
            "API Kubernetes",
            "de nouveau joignable".into(),
        )),
        _ => {}
    }

    // Pas de liste de pods avant la première réponse de l'API : rien à comparer.
    if previous.pods.is_empty() {
        return alerts;
    }
    for pod in &current.pods {
        let before = previous.pods.iter().find(|other| other.name == pod.name);
        let was_failing = before.is_some_and(|before| before.health == PodHealth::Failing);
        let restarted = before.is_some_and(|before| pod.restarts > before.restarts);
        if pod.health == PodHealth::Failing && !was_failing {
            alerts.push(Alert::state(Level::Error, &pod.name, pod.reason.clone()));
        } else if restarted {
            alerts.push(Alert::state(
                Level::Error,
                &pod.name,
                format!("redémarré ({} au total)", pod.restarts),
            ));
        }
    }
    alerts
}

#[derive(Debug, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub body: String,
    /// Sonore pour une erreur, muette pour un rétablissement.
    pub sound: bool,
}

#[derive(Default)]
pub struct AlertQueue {
    notified: HashMap<String, Instant>,
    pending: Vec<Alert>,
    flushed_at: Option<Instant>,
}

impl AlertQueue {
    /// `false` si la même alerte a déjà été signalée pendant son délai.
    pub fn push(&mut self, alert: Alert, now: Instant) -> bool {
        if let Some(at) = self.notified.get(&alert.key)
            && now.duration_since(*at) < alert.cooldown
        {
            return false;
        }
        self.notified
            .retain(|_, at| now.duration_since(*at) < LOG_COOLDOWN);
        self.notified.insert(alert.key.clone(), now);
        self.pending.push(alert);
        true
    }

    /// Notification regroupant les alertes en attente, une fois l'écart minimal passé.
    pub fn take(&mut self, now: Instant) -> Option<Notification> {
        if self.pending.is_empty()
            || self
                .flushed_at
                .is_some_and(|at| now.duration_since(at) < FLUSH_INTERVAL)
        {
            return None;
        }
        self.flushed_at = Some(now);
        let mut alerts = std::mem::take(&mut self.pending);
        // L'état du cluster explique souvent les erreurs des journaux : il passe en premier.
        alerts.sort_by_key(|alert| {
            (
                alert.level != Level::Error,
                alert.cooldown != STATE_COOLDOWN,
            )
        });
        let shorten = |text: &str| {
            let mut short: String = text.chars().take(MAX_LINE_CHARS).collect();
            if short.len() < text.len() {
                short.push('…');
            }
            short
        };
        if let [alert] = alerts.as_slice() {
            return Some(Notification {
                title: format!("Oasys — {}", alert.source),
                body: shorten(&alert.message),
                sound: alert.level == Level::Error,
            });
        }
        let errors = alerts
            .iter()
            .filter(|alert| alert.level == Level::Error)
            .count();
        let mut lines: Vec<String> = alerts
            .iter()
            .take(SHOWN_ALERTS)
            .map(|alert| shorten(&format!("{} : {}", alert.source, alert.message)))
            .collect();
        if alerts.len() > SHOWN_ALERTS {
            lines.push(format!("… et {} autre(s)", alerts.len() - SHOWN_ALERTS));
        }
        Some(Notification {
            title: if errors == 0 {
                "Oasys — rétabli".into()
            } else {
                format!("Oasys — {errors} erreur(s)")
            },
            body: lines.join("\n"),
            sound: errors > 0,
        })
    }
}

/// Notification macOS. Les textes passent en arguments d'`osascript`, jamais dans le script : une
/// ligne de journal ne peut pas y injecter d'AppleScript.
pub async fn notify(notification: Notification) -> Result<()> {
    let display = if notification.sound {
        "display notification (item 2 of argv) with title (item 1 of argv) sound name \"Basso\""
    } else {
        "display notification (item 2 of argv) with title (item 1 of argv)"
    };
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e", display, "-e", "end run", "--"])
        .args([&notification.title, &notification.body])
        .output()
        .await
        .context("lancement d'osascript")?;
    if !output.status.success() {
        bail!(
            "osascript : {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch_state::PodState;

    fn snapshot(api: ApiState, vmd: bool, pods: &[(PodHealth, &str, i32)]) -> Snapshot {
        Snapshot {
            processes: vec![("oasys-vmd".into(), vmd)],
            api,
            nodes: vec![("oasys-node".into(), true)],
            pods: pods
                .iter()
                .enumerate()
                .map(|(index, (health, reason, restarts))| PodState {
                    name: format!("ns/pod-{index}"),
                    health: *health,
                    reason: reason.to_string(),
                    restarts: *restarts,
                })
                .collect(),
            usage: None,
            warnings: vec![],
        }
    }

    fn error(source: &str, message: &str) -> LogLine {
        LogLine {
            source: source.into(),
            level: Level::Error,
            message: message.into(),
            replayed: false,
        }
    }

    #[test]
    fn only_changes_raise_state_alerts() {
        let before = snapshot(
            ApiState::Up,
            true,
            &[
                (PodHealth::Failing, "CrashLoopBackOff", 4),
                (PodHealth::Ready, "Running", 1),
            ],
        );
        assert!(transitions(&before, &before).is_empty());

        let after = snapshot(
            ApiState::Down("délai".into()),
            false,
            &[
                (PodHealth::Failing, "CrashLoopBackOff", 4),
                (PodHealth::Ready, "Running", 2),
            ],
        );
        let messages: Vec<String> = transitions(&before, &after)
            .into_iter()
            .map(|alert| format!("{} {}", alert.source, alert.message))
            .collect();
        assert_eq!(
            messages,
            [
                "oasys-vmd arrêté",
                "API Kubernetes injoignable : délai",
                "ns/pod-1 redémarré (2 au total)"
            ]
        );
        assert!(
            transitions(&after, &before)
                .iter()
                .all(|alert| alert.level == Level::Info)
        );
    }

    #[test]
    fn repeated_errors_notify_once_and_bursts_are_grouped() {
        let mut queue = AlertQueue::default();
        let start = Instant::now();
        let push = |queue: &mut AlertQueue, line: &LogLine, at| {
            queue.push(Alert::from_log(line).unwrap(), at)
        };
        assert!(push(
            &mut queue,
            &error("cp", "conteneur 95feb7 introuvable"),
            start
        ));
        assert!(!push(
            &mut queue,
            &error("cp", "conteneur 40a2b5 introuvable"),
            start
        ));
        assert_eq!(
            queue.take(start).unwrap(),
            Notification {
                title: "Oasys — cp".into(),
                body: "conteneur 95feb7 introuvable".into(),
                sound: true,
            }
        );

        for source in ["a", "b", "c", "d"] {
            assert!(push(&mut queue, &error(source, "boom"), start));
        }
        assert_eq!(queue.take(start + Duration::from_secs(1)), None);
        let grouped = queue.take(start + FLUSH_INTERVAL).unwrap();
        assert_eq!(grouped.title, "Oasys — 4 erreur(s)");
        assert!(grouped.body.ends_with("… et 1 autre(s)"));
        assert!(push(
            &mut queue,
            &error("cp", "conteneur 1 introuvable"),
            start + LOG_COOLDOWN
        ));
    }

    #[test]
    fn replayed_lines_never_alert() {
        let mut line = error("cp", "boom");
        line.replayed = true;
        assert_eq!(Alert::from_log(&line), None);
    }
}
