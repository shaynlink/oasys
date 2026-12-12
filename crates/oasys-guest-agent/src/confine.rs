//! Runtime Darwin sans VM (ADR-012) : l'agent tourne sur l'hôte, lancé par oasys-vmd, et
//! confine les processus du conteneur dans son dossier racine :
//! - chemins de l'image résolus sous la racine (`/bin/runner` → `<racine>/bin/runner`) ;
//! - `sandbox-exec` interdit l'écriture hors de la racine et des dossiers temporaires ;
//! - utilisateur dédié facultatif (`sudo -n -u _oasysdarwin`, règle sudoers du RUNBOOK).

use std::path::{Path, PathBuf};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
pub const SUDO: &str = "/usr/bin/sudo";
pub const ENV: &str = "/usr/bin/env";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confinement {
    pub root: PathBuf,
    pub sandbox: bool,
    pub run_as: Option<String>,
}

/// Commande à exécuter : argv complet (enveloppes comprises) et dossier courant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confined {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
}

/// Profil `sandbox-exec` : tout est permis sauf l'écriture hors de `root`, des dossiers
/// temporaires et des périphériques de terminal.
pub fn sandbox_profile(root: &Path) -> String {
    let root = root
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!(
        "(version 1)\n(allow default)\n(deny file-write*)\n(allow file-write*\n  (subpath \"{root}\")\n  (subpath \"/private/tmp\")\n  (subpath \"/private/var/folders\")\n  (literal \"/dev/null\")\n  (literal \"/dev/zero\")\n  (literal \"/dev/tty\")\n  (regex #\"^/dev/ttys[0-9]+$\")\n  (regex #\"^/dev/fd/\"))\n"
    )
}

/// Chemin absolu de l'image ramené sous la racine du conteneur.
pub fn under_root(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

impl Confinement {
    /// `env` : variables `CLÉ=valeur` du processus. `sudo` réinitialise l'environnement
    /// (`env_reset`) : avec un utilisateur dédié, elles sont repassées par `/usr/bin/env`.
    pub fn apply(&self, args: &[String], cwd: &str, env: &[String]) -> Confined {
        let mut program_args = args.to_vec();
        if let Some(program) = program_args.first_mut()
            && program.starts_with('/')
        {
            let inside = under_root(&self.root, program);
            if inside.is_file() {
                *program = inside.display().to_string();
            }
        }
        let cwd = if cwd.is_empty() {
            self.root.clone()
        } else {
            under_root(&self.root, cwd)
        };
        let mut argv = Vec::new();
        if let Some(user) = &self.run_as {
            argv.extend([
                SUDO.to_string(),
                "-n".into(),
                "-u".into(),
                user.clone(),
                "--".into(),
                ENV.to_string(),
            ]);
            argv.extend(env.iter().filter(|pair| pair.contains('=')).cloned());
        }
        if self.sandbox {
            argv.extend([
                SANDBOX_EXEC.to_string(),
                "-p".into(),
                sandbox_profile(&self.root),
            ]);
        }
        argv.extend(program_args);
        Confined { argv, cwd }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_paths_resolve_under_the_root_and_wrappers_stack() {
        let root = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(root.path().join("bin")).expect("mkdir");
        std::fs::write(root.path().join("bin/runner"), b"#!/bin/sh\n").expect("write");
        let confinement = Confinement {
            root: root.path().into(),
            sandbox: true,
            run_as: Some("_oasysdarwin".into()),
        };
        let confined = confinement.apply(
            &["/bin/runner".into(), "--once".into()],
            "/work",
            &[
                "ACTIONS_RUNNER_INPUT_JITCONFIG=abc".into(),
                "invalide".into(),
            ],
        );
        assert_eq!(
            &confined.argv[..7],
            [
                "/usr/bin/sudo",
                "-n",
                "-u",
                "_oasysdarwin",
                "--",
                "/usr/bin/env",
                "ACTIONS_RUNNER_INPUT_JITCONFIG=abc"
            ],
            "sudo réinitialise l'environnement : il est repassé par env"
        );
        assert_eq!(confined.argv[7], SANDBOX_EXEC);
        assert!(confined.argv[9].contains(&format!("(subpath \"{}\")", root.path().display())));
        assert_eq!(
            confined.argv[10],
            root.path().join("bin/runner").display().to_string()
        );
        assert_eq!(confined.cwd, root.path().join("work"));
        let host = Confinement {
            root: root.path().into(),
            sandbox: false,
            run_as: None,
        };
        let plain = host.apply(
            &["/bin/sh".into(), "-c".into(), "true".into()],
            "",
            &["A=1".into()],
        );
        assert_eq!(
            plain.argv,
            ["/bin/sh", "-c", "true"],
            "binaire absent de la racine : celui de l'hôte"
        );
        assert_eq!(plain.cwd, root.path());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sandbox_profile_blocks_writes_outside_the_root() {
        let root = tempfile::tempdir().expect("tmp");
        let outside = tempfile::tempdir_in(std::env::var("HOME").expect("HOME")).expect("tmp");
        let confinement = Confinement {
            root: root.path().into(),
            sandbox: true,
            run_as: None,
        };
        let script = format!(
            "touch {inside} && ! touch {outside} 2>/dev/null",
            inside = root.path().join("ok").display(),
            outside = outside.path().join("ko").display()
        );
        let confined = confinement.apply(&["/bin/sh".into(), "-c".into(), script], "", &[]);
        let status = std::process::Command::new(&confined.argv[0])
            .args(&confined.argv[1..])
            .current_dir(&confined.cwd)
            .status()
            .expect("sandbox-exec");
        assert!(
            status.success(),
            "écriture dans la racine permise, ailleurs refusée"
        );
        assert!(root.path().join("ok").exists() && !outside.path().join("ko").exists());
    }
}
