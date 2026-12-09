//! Processus de l'invité : lancement (tubes ou pseudo-terminal), flux de sortie, signaux.

use crate::confine::Confinement;
use crate::error::{AgentError, Result};
use oasys_cri_proto::guest::v1 as agent;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tonic::Status;

pub type EventSender = mpsc::Sender<Result<agent::ProcessEvent, Status>>;

/// Entrées d'un processus interactif.
#[derive(Debug)]
pub enum Input {
    Stdin(Vec<u8>),
    Resize { width: u16, height: u16 },
    CloseStdin,
}

fn event(kind: agent::process_event::Kind) -> Result<agent::ProcessEvent, Status> {
    Ok(agent::ProcessEvent { kind: Some(kind) })
}

/// Processus en cours, par identifiant : canal de signaux vers la tâche qui possède le fils.
#[derive(Default, Clone)]
pub struct ProcessTable {
    running: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<i32>>>>,
    /// Runtime Darwin sans VM : racine, sandbox et utilisateur des processus (ADR-012).
    confinement: Option<Arc<Confinement>>,
}

#[cfg(unix)]
fn apply_user(command: &mut tokio::process::Command, user: Option<&agent::User>) -> Result<()> {
    let Some(name) = user.map(|u| u.username.as_str()).filter(|n| !n.is_empty()) else {
        return Ok(());
    };
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| AgentError::InvalidArgument(format!("utilisateur invalide {name}")))?;
    // SAFETY: getpwnam renvoie un pointeur vers une structure statique, lue immédiatement.
    let entry = unsafe { libc::getpwnam(c_name.as_ptr()) };
    if entry.is_null() {
        return Err(AgentError::InvalidArgument(format!(
            "utilisateur inconnu : {name}"
        )));
    }
    // SAFETY: `entry` est non nul et ses champs sont valides jusqu'au prochain appel getpw*.
    let (uid, gid, home) = unsafe {
        let entry = &*entry;
        (
            entry.pw_uid,
            entry.pw_gid,
            std::ffi::CStr::from_ptr(entry.pw_dir)
                .to_string_lossy()
                .into_owned(),
        )
    };
    command
        .uid(uid)
        .gid(gid)
        .env("USER", name)
        .env("LOGNAME", name)
        .env("HOME", home);
    Ok(())
}

#[cfg(not(unix))]
fn apply_user(_: &mut tokio::process::Command, user: Option<&agent::User>) -> Result<()> {
    if user.is_some_and(|u| !u.username.is_empty()) {
        return Err(AgentError::Unsupported("changement d'utilisateur"));
    }
    Ok(())
}

fn command_for(
    spec: &agent::ProcessSpec,
    confinement: Option<&Confinement>,
) -> Result<tokio::process::Command> {
    if spec.args.is_empty() {
        return Err(AgentError::InvalidArgument("args vide".into()));
    }
    let (argv, cwd) = match confinement {
        Some(confinement) => {
            let confined = confinement.apply(&spec.args, &spec.cwd, &spec.env);
            (confined.argv, Some(confined.cwd))
        }
        None => (
            spec.args.clone(),
            (!spec.cwd.is_empty()).then(|| spec.cwd.clone().into()),
        ),
    };
    let mut command = tokio::process::Command::new(&argv[0]);
    command.args(&argv[1..]);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    for pair in &spec.env {
        if let Some((key, value)) = pair.split_once('=') {
            command.env(key, value);
        }
    }
    if confinement.is_some_and(|c| c.run_as.is_some()) {
        if spec.user.as_ref().is_some_and(|u| !u.username.is_empty()) {
            return Err(AgentError::InvalidArgument(
                "runtime Darwin : l'utilisateur est fixé par oasys-vmd (--run-as)".into(),
            ));
        }
    } else {
        apply_user(&mut command, spec.user.as_ref())?;
    }
    command.kill_on_drop(true);
    Ok(command)
}

async fn forward<R: AsyncRead + Unpin>(mut reader: R, events: EventSender, stderr: bool) {
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let chunk = buffer[..n].to_vec();
                let kind = if stderr {
                    agent::process_event::Kind::Stderr(chunk)
                } else {
                    agent::process_event::Kind::Stdout(chunk)
                };
                if events.send(event(kind)).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(255)
}

#[cfg(unix)]
mod pty {
    use std::fs::File;
    use std::os::fd::{FromRawFd, OwnedFd};

    pub struct Pty {
        pub master: OwnedFd,
        pub slave: OwnedFd,
    }

    pub fn open() -> std::io::Result<Pty> {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty écrit deux descripteurs valides en cas de succès.
        let status = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: descripteurs fraîchement ouverts, possédés désormais par OwnedFd.
        Ok(unsafe {
            Pty {
                master: OwnedFd::from_raw_fd(master),
                slave: OwnedFd::from_raw_fd(slave),
            }
        })
    }

    pub fn resize(master: &File, width: u16, height: u16) {
        use std::os::fd::AsRawFd;
        let size = libc::winsize {
            ws_row: height,
            ws_col: width,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: ioctl TIOCSWINSZ sur le maître du pty avec une winsize valide.
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    }
}

impl ProcessTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Table dont les processus sont confinés (runtime Darwin sans VM).
    pub fn confined(confinement: Confinement) -> Self {
        Self {
            running: Arc::default(),
            confinement: Some(Arc::new(confinement)),
        }
    }

    pub fn signal(&self, process_id: &str, signal: i32) -> Result<()> {
        let running = self
            .running
            .lock()
            .map_err(|_| AgentError::Unsupported("table de processus (verrou empoisonné)"))?;
        let sender = running
            .get(process_id)
            .ok_or_else(|| AgentError::NotFound(process_id.into()))?;
        sender
            .send(signal)
            .map_err(|_| AgentError::NotFound(process_id.into()))
    }

    /// Envoie `signal` à tous les processus en cours ; renvoie leur nombre (arrêt de l'agent).
    pub fn signal_all(&self, signal: i32) -> usize {
        let Ok(running) = self.running.lock() else {
            return 0;
        };
        running
            .values()
            .filter(|sender| sender.send(signal).is_ok())
            .count()
    }

    /// Nombre de processus en cours.
    pub fn len(&self) -> usize {
        self.running.lock().map(|r| r.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn register(&self, process_id: &str) -> Result<mpsc::UnboundedReceiver<i32>> {
        let mut running = self
            .running
            .lock()
            .map_err(|_| AgentError::Unsupported("table de processus (verrou empoisonné)"))?;
        if running.contains_key(process_id) {
            return Err(AgentError::InvalidArgument(format!(
                "processus {process_id} déjà en cours"
            )));
        }
        let (sender, receiver) = mpsc::unbounded_channel();
        running.insert(process_id.to_string(), sender);
        Ok(receiver)
    }

    fn unregister(&self, process_id: &str) {
        if let Ok(mut running) = self.running.lock() {
            running.remove(process_id);
        }
    }

    /// Lance `spec` ; les événements (Started, sorties, Exited) partent dans `events`.
    /// `input` n'est lu que pour un processus interactif (Exec).
    pub fn launch(
        &self,
        spec: agent::ProcessSpec,
        events: EventSender,
        input: Option<mpsc::Receiver<Input>>,
    ) -> Result<()> {
        let mut command = command_for(&spec, self.confinement.as_deref())?;
        let interactive = input.is_some();
        #[cfg(unix)]
        let pty = if spec.terminal {
            Some(pty::open()?)
        } else {
            None
        };
        #[cfg(not(unix))]
        if spec.terminal {
            return Err(AgentError::Unsupported("terminal (TTY)"));
        }
        #[cfg(unix)]
        if let Some(pty) = &pty {
            use std::os::fd::AsRawFd;
            let slave = pty.slave.as_raw_fd();
            command.stdin(Stdio::from(pty.slave.try_clone()?));
            command.stdout(Stdio::from(pty.slave.try_clone()?));
            command.stderr(Stdio::from(pty.slave.try_clone()?));
            // SAFETY: setsid et TIOCSCTTY sont async-signal-safe, exécutés dans le fils avant exec.
            unsafe {
                command.pre_exec(move || {
                    if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        #[cfg(unix)]
        let piped = pty.is_none();
        #[cfg(not(unix))]
        let piped = true;
        if piped {
            command.stdin(if interactive {
                Stdio::piped()
            } else {
                Stdio::null()
            });
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        let signals = self.register(&spec.process_id)?;
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                self.unregister(&spec.process_id);
                return Err(error.into());
            }
        };
        let pid = child.id().unwrap_or(0);
        let mut readers = Vec::new();
        let mut stdin: Option<Box<dyn AsyncWrite + Send + Unpin>> = None;
        #[cfg(unix)]
        let mut resize_target: Option<std::fs::File> = None;
        #[cfg(unix)]
        if let Some(pty) = pty {
            drop(pty.slave);
            let master = std::fs::File::from(pty.master);
            let writer = master.try_clone()?;
            resize_target = Some(master.try_clone()?);
            readers.push(tokio::spawn(forward(
                tokio::fs::File::from_std(master),
                events.clone(),
                false,
            )));
            stdin = Some(Box::new(tokio::fs::File::from_std(writer)));
        }
        if let Some(out) = child.stdout.take() {
            readers.push(tokio::spawn(forward(out, events.clone(), false)));
        }
        if let Some(err) = child.stderr.take() {
            readers.push(tokio::spawn(forward(err, events.clone(), true)));
        }
        if let Some(pipe) = child.stdin.take() {
            stdin = Some(Box::new(pipe));
        }
        let table = self.clone();
        let process_id = spec.process_id.clone();
        tokio::spawn(async move {
            let _ = events
                .send(event(agent::process_event::Kind::StartedPid(pid)))
                .await;
            let mut signals = signals;
            let mut input = input;
            let status = loop {
                tokio::select! {
                    status = child.wait() => break status,
                    Some(signal) = signals.recv() => {
                        #[cfg(unix)]
                        // SAFETY: signal envoyé au PID de notre propre processus fils.
                        unsafe { libc::kill(pid as i32, signal) };
                        #[cfg(not(unix))]
                        { let _ = signal; let _ = child.start_kill(); }
                    }
                    Some(message) = async { match input.as_mut() { Some(rx) => rx.recv().await, None => None } } => {
                        match message {
                            Input::Stdin(bytes) => {
                                if let Some(writer) = stdin.as_mut() {
                                    let _ = writer.write_all(&bytes).await;
                                    let _ = writer.flush().await;
                                }
                            }
                            Input::CloseStdin => stdin = None,
                            Input::Resize { width, height } => {
                                #[cfg(unix)]
                                if let Some(master) = &resize_target { pty::resize(master, width, height); }
                                #[cfg(not(unix))]
                                { let _ = (width, height); }
                            }
                        }
                    }
                }
            };
            drop(stdin);
            for reader in readers {
                let _ = reader.await;
            }
            let code = status.map(exit_code).unwrap_or(255);
            table.unregister(&process_id);
            let _ = events
                .send(event(agent::process_event::Kind::ExitCode(code)))
                .await;
        });
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use agent::process_event::Kind;

    fn spec(id: &str, args: &[&str]) -> agent::ProcessSpec {
        agent::ProcessSpec {
            process_id: id.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env: vec!["GREETING=bonjour".into()],
            ..Default::default()
        }
    }

    async fn collect(
        mut rx: mpsc::Receiver<Result<agent::ProcessEvent, Status>>,
    ) -> (Vec<u8>, Vec<u8>, i32) {
        let (mut out, mut err, mut code) = (Vec::new(), Vec::new(), -1);
        while let Some(Ok(event)) = rx.recv().await {
            match event.kind {
                Some(Kind::Stdout(b)) => out.extend(b),
                Some(Kind::Stderr(b)) => err.extend(b),
                Some(Kind::ExitCode(c)) => code = c,
                _ => {}
            }
        }
        (out, err, code)
    }

    #[tokio::test]
    async fn run_streams_output_and_exit_code() {
        let table = ProcessTable::new();
        let (tx, rx) = mpsc::channel(16);
        table
            .launch(
                spec(
                    "p1",
                    &["/bin/sh", "-c", "echo $GREETING; echo oups >&2; exit 3"],
                ),
                tx,
                None,
            )
            .expect("launch");
        let (out, err, code) = collect(rx).await;
        assert_eq!(
            (out.as_slice(), err.as_slice(), code),
            (&b"bonjour\n"[..], &b"oups\n"[..], 3)
        );
    }

    #[tokio::test]
    async fn exec_reads_stdin_and_signals_terminate() {
        let table = ProcessTable::new();
        let (tx, rx) = mpsc::channel(16);
        let (input, input_rx) = mpsc::channel(4);
        table
            .launch(spec("cat", &["/bin/cat"]), tx, Some(input_rx))
            .expect("launch");
        input
            .send(Input::Stdin(b"salut".to_vec()))
            .await
            .expect("stdin");
        input.send(Input::CloseStdin).await.expect("close");
        let (out, _, code) = collect(rx).await;
        assert_eq!((out.as_slice(), code), (&b"salut"[..], 0));

        let (tx, rx) = mpsc::channel(16);
        table
            .launch(spec("sleep", &["/bin/sleep", "30"]), tx, None)
            .expect("launch");
        assert!(
            table
                .launch(spec("sleep", &["/bin/true"]), mpsc::channel(1).0, None)
                .is_err(),
            "identifiant unique"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        table.signal("sleep", libc::SIGTERM).expect("signal");
        assert_eq!(collect(rx).await.2, 128 + libc::SIGTERM);
        assert!(matches!(
            table.signal("sleep", 9),
            Err(AgentError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn terminal_processes_get_a_tty() {
        let table = ProcessTable::new();
        let (tx, rx) = mpsc::channel(16);
        let mut tty = spec("tty", &["/bin/sh", "-c", "test -t 0 && echo tty"]);
        tty.terminal = true;
        table
            .launch(tty, tx, Some(mpsc::channel(1).1))
            .expect("launch");
        let (out, _, code) = collect(rx).await;
        assert_eq!(code, 0);
        assert!(String::from_utf8_lossy(&out).contains("tty"));
    }
}
