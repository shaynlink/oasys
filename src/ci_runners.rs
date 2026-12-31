//! Runners GitHub Actions auto-scalés (ARC, `ci.runners` d'oasys.yaml) : une release Helm
//! `gha-runner-scale-set` par runner, dans le namespace du projet.
//!
//! Le Secret GitHub (GitHub App recommandée, ou PAT) est créé par l'utilisateur : Oasys ne fait
//! que le référencer (`githubConfigSecret`). Les pods des runners prennent la RuntimeClass
//! oasys qui correspond au mode (pod-VM Linux, VM macOS ou Windows, runtime Darwin).

use crate::config::{Manifest, RunnerConfig, RunnerMode};
use serde_json::{Value, json};

pub const ARC_CHARTS: &str = "oci://ghcr.io/actions/actions-runner-controller-charts";
pub const ARC_VERSION: &str = "0.15.1";
pub const ARC_RELEASE: &str = "arc";
pub const ARC_NAMESPACE: &str = "arc-systems";
/// Compte de service du contrôleur : `<release>-gha-rs-controller`.
const ARC_CONTROLLER_SA: &str = "arc-gha-rs-controller";
const SCALE_SET_CHART: &str = "gha-runner-scale-set";

/// Runner GitHub Actions installé à la volée dans les VM macOS/Windows et le runtime Darwin.
pub const RUNNER_VERSION: &str = "2.338.2";
pub(crate) const RUNNER_OSX_ARM64_SHA256: &str =
    "25a065af409ffa317ab4d5a3b614dd15fc9c40f2172bc1b35a1b1258e919a388";
const RUNNER_WIN_ARM64_SHA256: &str =
    "0790e3f586c2c5388ed8e293e7cef01bd0e8a2c5c68dd0a628f848b61da4b3a7";
/// Image Linux officielle des runners (modes `linux-*`).
pub(crate) const LINUX_RUNNER_IMAGE: &str = "ghcr.io/actions/actions-runner";
/// Image darwin/arm64 du runner, publiée par `oasys vm image build darwin-runner`.
pub const DARWIN_RUNNER_IMAGE: &str = "127.0.0.1:5050/oasys/darwin-runner";

impl RunnerMode {
    pub fn runtime_class(self) -> &'static str {
        match self {
            RunnerMode::LinuxDind | RunnerMode::LinuxKubernetes => "oasys",
            RunnerMode::Macos => "oasys-macos",
            RunnerMode::Windows => "oasys-windows",
            RunnerMode::Darwin => "oasys-darwin",
        }
    }

    /// Ressource étendue du nœud consommée par un runner (VM sous licence ou coûteuse).
    fn vm_resource(self) -> Option<&'static str> {
        match self {
            RunnerMode::Macos => Some("oasys.dev/macos-vm"),
            RunnerMode::Windows => Some("oasys.dev/windows-vm"),
            _ => None,
        }
    }
}

/// Démarrage macOS : l'agent tourne en root (LaunchDaemon), le runner sous l'utilisateur de
/// l'image (`admin` pour les images Tart, surchargé par `OASYS_RUNNER_USER`).
fn macos_bootstrap() -> String {
    format!(
        r#"set -euo pipefail
user="${{OASYS_RUNNER_USER:-admin}}"
home="$(dscl . -read "/Users/$user" NFSHomeDirectory | awk '{{print $2}}')"
dir="$home/actions-runner"
if [ ! -x "$dir/run.sh" ]; then
  archive="$(mktemp -d)/runner.tar.gz"
  curl -fsSL -o "$archive" "https://github.com/actions/runner/releases/download/v{RUNNER_VERSION}/actions-runner-osx-arm64-{RUNNER_VERSION}.tar.gz"
  echo "{RUNNER_OSX_ARM64_SHA256}  $archive" | shasum -a 256 -c -
  sudo -u "$user" mkdir -p "$dir"
  sudo -u "$user" tar -xzf "$archive" -C "$dir"
fi
cd "$dir"
exec sudo -u "$user" -H ./run.sh --jitconfig "$ACTIONS_RUNNER_INPUT_JITCONFIG"
"#
    )
}

/// Démarrage Darwin : déjà confiné dans la racine du conteneur, sous l'utilisateur du runtime.
/// Les toolchains de l'hôte (rustup, Xcode, Homebrew) servent en lecture ; tout ce qu'un job
/// écrit (HOME, caches cargo et SwiftPM) reste dans la racine, seule zone inscriptible.
fn darwin_bootstrap() -> String {
    format!(
        r#"set -euo pipefail
host_home="${{HOME:-}}"
if [ -n "$host_home" ]; then
  export RUSTUP_HOME="${{RUSTUP_HOME:-$host_home/.rustup}}"
  export PATH="$host_home/.cargo/bin:$PATH"
fi
export HOME="$PWD"
export CARGO_HOME="$PWD/.cargo"
dir="$PWD/actions-runner"
if [ ! -x "$dir/run.sh" ]; then
  mkdir -p "$dir"
  curl -fsSL -o runner.tar.gz "https://github.com/actions/runner/releases/download/v{RUNNER_VERSION}/actions-runner-osx-arm64-{RUNNER_VERSION}.tar.gz"
  echo "{RUNNER_OSX_ARM64_SHA256}  runner.tar.gz" | shasum -a 256 -c -
  tar -xzf runner.tar.gz -C "$dir"
  rm runner.tar.gz
fi
cd "$dir"
exec ./run.sh --jitconfig "$ACTIONS_RUNNER_INPUT_JITCONFIG"
"#
    )
}

/// Démarrage Windows : l'agent est un service LocalSystem, le runner tourne sous ce compte.
fn windows_bootstrap() -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
$dir = 'C:\actions-runner'
if (-not (Test-Path "$dir\run.cmd")) {{
  $zip = Join-Path $env:TEMP 'runner.zip'
  Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/actions/runner/releases/download/v{RUNNER_VERSION}/actions-runner-win-arm64-{RUNNER_VERSION}.zip' -OutFile $zip
  if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne '{RUNNER_WIN_ARM64_SHA256}') {{ throw 'empreinte SHA-256 du runner invalide' }}
  Expand-Archive -Path $zip -DestinationPath $dir -Force
  Remove-Item $zip
}}
Set-Location $dir
& .\run.cmd --jitconfig $env:ACTIONS_RUNNER_INPUT_JITCONFIG
exit $LASTEXITCODE
"#
    )
}

fn runner_container(runner: &RunnerConfig) -> Value {
    let image = runner.image.clone().unwrap_or_else(|| match runner.mode {
        RunnerMode::LinuxDind | RunnerMode::LinuxKubernetes => {
            format!("{LINUX_RUNNER_IMAGE}:{RUNNER_VERSION}")
        }
        RunnerMode::Darwin => format!("{DARWIN_RUNNER_IMAGE}:{RUNNER_VERSION}"),
        // La validation exige une image de VM pour macOS et Windows.
        RunnerMode::Macos | RunnerMode::Windows => String::new(),
    });
    let command: Vec<String> = match runner.mode {
        RunnerMode::LinuxDind | RunnerMode::LinuxKubernetes => {
            vec!["/home/runner/run.sh".into()]
        }
        RunnerMode::Macos => vec!["/bin/bash".into(), "-c".into(), macos_bootstrap()],
        RunnerMode::Darwin => vec!["/bin/bash".into(), "-c".into(), darwin_bootstrap()],
        RunnerMode::Windows => vec![
            "powershell.exe".into(),
            "-NoProfile".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            windows_bootstrap(),
        ],
    };
    let mut container = json!({
        "name": "runner",
        "image": image,
        "command": command,
    });
    if runner.mode == RunnerMode::LinuxKubernetes {
        container["env"] = json!([
            {"name": "ACTIONS_RUNNER_REQUIRE_JOB_CONTAINER", "value": "false"}
        ]);
    }
    if let Some(resource) = runner.mode.vm_resource() {
        container["resources"] = json!({
            "requests": {resource: "1"},
            "limits": {resource: "1"},
        });
    }
    for (resource, ceiling) in [("cpu", &runner.cpu), ("memory", &runner.memory)] {
        if let Some(ceiling) = ceiling {
            container["resources"]["limits"][resource] = json!(ceiling);
        }
    }
    container
}

/// Valeurs Helm de la scale set `runner` (chart `gha-runner-scale-set`).
pub fn scale_set_values(runner: &RunnerConfig) -> Value {
    let mut values = json!({
        "githubConfigUrl": runner.github_url,
        "githubConfigSecret": runner.secret,
        "runnerScaleSetName": runner.name,
        "minRunners": runner.min,
        "maxRunners": runner.max,
        "controllerServiceAccount": {
            "namespace": ARC_NAMESPACE,
            "name": ARC_CONTROLLER_SA,
        },
        "template": {
            "spec": {
                "runtimeClassName": runner.mode.runtime_class(),
                "restartPolicy": "Never",
                "containers": [runner_container(runner)],
            }
        }
    });
    match runner.mode {
        // dind : conteneur `docker:dind` privilégié dans la pod-VM (ADR-008), emptyDir sur le
        // disque scratch de la VM (ADR-009).
        RunnerMode::LinuxDind => values["containerMode"] = json!({"type": "dind"}),
        RunnerMode::LinuxKubernetes => {
            values["containerMode"] = json!({
                "type": "kubernetes",
                "kubernetesModeWorkVolumeClaim": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "oasys-apfs",
                    "resources": {"requests": {"storage": runner.work_volume.clone()}},
                }
            });
        }
        RunnerMode::Macos | RunnerMode::Windows | RunnerMode::Darwin => {}
    }
    values
}

/// Nom de la release Helm d'un runner.
pub fn release_name(runner: &RunnerConfig) -> String {
    format!("ci-{}", runner.name)
}

/// Commande `helm upgrade --install` de la scale set (valeurs déjà écrites dans `values`).
pub fn helm_install_args(
    manifest: &Manifest,
    runner: &RunnerConfig,
    values: &std::path::Path,
    context: &str,
) -> Vec<String> {
    vec![
        "upgrade".into(),
        "--install".into(),
        release_name(runner),
        format!("{ARC_CHARTS}/{SCALE_SET_CHART}"),
        "--namespace".into(),
        manifest.namespace(),
        "--kube-context".into(),
        context.into(),
        "--create-namespace".into(),
        "--version".into(),
        ARC_VERSION.into(),
        "--values".into(),
        values.display().to_string(),
        "--wait".into(),
        "--timeout".into(),
        "5m".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner(mode: RunnerMode, image: Option<&str>) -> RunnerConfig {
        RunnerConfig {
            name: "oasys-macos".into(),
            github_url: "https://github.com/acme/app".into(),
            secret: "github-app".into(),
            mode,
            image: image.map(str::to_string),
            min: 0,
            max: 2,
            work_volume: "10Gi".into(),
            cpu: None,
            memory: None,
        }
    }

    #[test]
    fn dind_runs_privileged_in_the_pod_vm() {
        let values = scale_set_values(&runner(RunnerMode::LinuxDind, None));
        assert_eq!(values["containerMode"]["type"], "dind");
        assert_eq!(values["template"]["spec"]["runtimeClassName"], "oasys");
        assert_eq!(
            values["template"]["spec"]["containers"][0]["image"],
            format!("ghcr.io/actions/actions-runner:{RUNNER_VERSION}")
        );
        assert_eq!(
            values["controllerServiceAccount"]["name"],
            "arc-gha-rs-controller"
        );
        assert_eq!(values["githubConfigSecret"], "github-app");
    }

    #[test]
    fn ceilings_of_a_job_reach_its_container() {
        let mut runner = runner(RunnerMode::Macos, Some("registry/macos:1"));
        runner.memory = Some("3Gi".into());
        let values = scale_set_values(&runner);
        let limits = &values["template"]["spec"]["containers"][0]["resources"]["limits"];
        assert_eq!(limits, &json!({"memory": "3Gi", "oasys.dev/macos-vm": "1"}));
    }

    #[test]
    fn kubernetes_mode_uses_an_apfs_work_volume() {
        let values = scale_set_values(&runner(RunnerMode::LinuxKubernetes, None));
        let claim = &values["containerMode"]["kubernetesModeWorkVolumeClaim"];
        assert_eq!(claim["storageClassName"], "oasys-apfs");
        assert_eq!(claim["resources"]["requests"]["storage"], "10Gi");
    }

    #[test]
    fn macos_runner_claims_a_licensed_vm_and_verifies_the_runner() {
        let values = scale_set_values(&runner(
            RunnerMode::Macos,
            Some("ghcr.io/cirruslabs/macos-tahoe-base:latest"),
        ));
        let container = &values["template"]["spec"]["containers"][0];
        assert_eq!(
            values["template"]["spec"]["runtimeClassName"],
            "oasys-macos"
        );
        assert_eq!(
            container["name"], "runner",
            "ARC injecte la config JIT dans `runner`"
        );
        assert_eq!(container["resources"]["limits"]["oasys.dev/macos-vm"], "1");
        let script = container["command"][2].as_str().expect("script");
        assert!(script.contains(RUNNER_OSX_ARM64_SHA256));
        assert!(script.contains("--jitconfig \"$ACTIONS_RUNNER_INPUT_JITCONFIG\""));
        assert!(values.get("containerMode").is_none());
    }

    #[test]
    fn windows_and_darwin_runners_bootstrap_natively() {
        let windows = scale_set_values(&runner(RunnerMode::Windows, Some("registry/win11:1")));
        let container = &windows["template"]["spec"]["containers"][0];
        assert_eq!(container["command"][0], "powershell.exe");
        assert!(
            container["command"][5]
                .as_str()
                .expect("script")
                .contains(RUNNER_WIN_ARM64_SHA256)
        );
        assert_eq!(
            container["resources"]["requests"]["oasys.dev/windows-vm"],
            "1"
        );
        let darwin = scale_set_values(&runner(RunnerMode::Darwin, Some("registry/xcode:16")));
        assert_eq!(
            darwin["template"]["spec"]["runtimeClassName"],
            "oasys-darwin"
        );
        assert!(
            darwin["template"]["spec"]["containers"][0]
                .get("resources")
                .is_none()
        );
    }

    #[test]
    fn darwin_runner_defaults_to_the_local_image_and_keeps_host_toolchains() {
        let darwin = scale_set_values(&runner(RunnerMode::Darwin, None));
        let container = &darwin["template"]["spec"]["containers"][0];
        assert_eq!(
            container["image"],
            format!("{DARWIN_RUNNER_IMAGE}:{RUNNER_VERSION}")
        );
        let dir = tempfile::tempdir().expect("tmp");
        let script = container["command"][2].as_str().expect("script");
        let prelude = &script[..script.find("dir=").expect("prélude")];
        let output = std::process::Command::new("/bin/bash")
            .arg("-c")
            .arg(format!(
                "{prelude}echo \"$HOME|$RUSTUP_HOME|$CARGO_HOME|${{PATH%%:*}}\""
            ))
            .current_dir(dir.path())
            .env("HOME", "/Users/dev")
            .env_remove("RUSTUP_HOME")
            .output()
            .expect("bash");
        let cwd = dir
            .path()
            .canonicalize()
            .expect("cwd")
            .display()
            .to_string();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            format!("{cwd}|/Users/dev/.rustup|{cwd}/.cargo|/Users/dev/.cargo/bin")
        );
    }
}
