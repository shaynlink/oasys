use crate::internal_db::InternalDb;
use crate::state::OasysPaths;
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Missing,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticItem {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub host_os: String,
    pub arch: String,
    pub cpu: String,
    pub cores: String,
    pub memory_gb: String,
    pub checks: Vec<DiagnosticItem>,
}

/// Runs non-destructive diagnostics on macOS, Apple Silicon hardware, `apple/container`, K8s, DNS, and PKI.
pub fn run_doctor(paths: &OasysPaths) -> DoctorReport {
    let host_os = format!(
        "{} {}",
        run_capture("uname", &["-s"]).unwrap_or_else(|| "unknown".into()),
        run_capture("sw_vers", &["-productVersion"]).unwrap_or_else(|| "unknown".into())
    );
    let arch = run_capture("uname", &["-m"]).unwrap_or_else(|| "unknown".into());
    let cpu = run_capture("sysctl", &["-n", "machdep.cpu.brand_string"])
        .unwrap_or_else(|| "unknown".into());
    let cores = run_capture("sysctl", &["-n", "hw.ncpu"]).unwrap_or_else(|| "?".into());
    let memory_gb = run_capture("sysctl", &["-n", "hw.memsize"])
        .and_then(|s| s.parse::<u64>().ok())
        .map(|bytes| format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0)))
        .unwrap_or_else(|| "?".into());

    let mut checks = vec![
        check_binary("container", &["--version"], CheckStatus::Missing),
        for_kubernetes(check_binary(
            "kubectl",
            &["version", "--client"],
            CheckStatus::Warn,
        )),
        for_kubernetes(check_binary(
            "helm",
            &["version", "--short"],
            CheckStatus::Warn,
        )),
        check_binary("security", &["help"], CheckStatus::Warn),
        check_binary("openssl", &["version"], CheckStatus::Warn),
        check_binary("pfctl", &["-s", "info"], CheckStatus::Warn),
    ];

    let k8s_plugin = Path::new("/usr/local/libexec/container/plugins/k8s/bin/k8s");
    checks.push(for_kubernetes(if k8s_plugin.exists() {
        DiagnosticItem {
            name: "container k8s plugin".into(),
            status: CheckStatus::Ok,
            detail: k8s_plugin.display().to_string(),
        }
    } else {
        DiagnosticItem {
            name: "container k8s plugin".into(),
            status: CheckStatus::Warn,
            detail: format!("Absent à {}", k8s_plugin.display()),
        }
    }));

    checks.push(check_qemu());
    checks.push(check_binary("hdiutil", &["help"], CheckStatus::Warn));
    checks.push(check_container_daemon());
    checks.push(check_resolvers());
    checks.push(check_pki(paths));
    checks.push(check_lilia_internal_db(paths));

    DoctorReport {
        host_os,
        arch,
        cpu,
        cores,
        memory_gb,
        checks,
    }
}

/// Dit d'un outil absent que seuls les projets sur Kubernetes en ont besoin.
fn for_kubernetes(mut item: DiagnosticItem) -> DiagnosticItem {
    if item.status != CheckStatus::Ok {
        item.detail
            .push_str(" (inutile sans `engine = \"kubernetes\"`)");
    }
    item
}

/// QEMU + firmware EDK2 (VM Windows ARM, ADR-012) et swtpm (TPM émulé, facultatif).
fn check_qemu() -> DiagnosticItem {
    match crate::vm_images::locate_qemu() {
        Some(tools) => DiagnosticItem {
            name: "qemu (pods Windows)".into(),
            status: CheckStatus::Ok,
            detail: format!(
                "{} ; firmware {} ; swtpm {}",
                tools.binary.display(),
                tools.firmware.display(),
                tools.swtpm.map_or_else(
                    || "absent (contrôle TPM levé)".into(),
                    |p| p.display().to_string()
                )
            ),
        },
        None => DiagnosticItem {
            name: "qemu (pods Windows)".into(),
            status: CheckStatus::Warn,
            detail:
                "qemu-system-aarch64 ou edk2-aarch64-code.fd absent : `brew install qemu swtpm`"
                    .into(),
        },
    }
}

fn check_binary(bin: &str, args: &[&str], missing_severity: CheckStatus) -> DiagnosticItem {
    match Command::new(bin).args(args).output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let first_line = stdout
                .lines()
                .chain(stderr.lines())
                .find(|l| !l.trim().is_empty())
                .unwrap_or("disponible")
                .trim()
                .to_string();
            DiagnosticItem {
                name: bin.to_string(),
                status: CheckStatus::Ok,
                detail: first_line,
            }
        }
        Err(_) => DiagnosticItem {
            name: bin.to_string(),
            status: missing_severity,
            detail: "binaire introuvable dans PATH".to_string(),
        },
    }
}

fn check_container_daemon() -> DiagnosticItem {
    match Command::new("container")
        .args(["system", "status"])
        .output()
    {
        Ok(out) if out.status.success() => DiagnosticItem {
            name: "container apiserver".into(),
            status: CheckStatus::Ok,
            detail: String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("actif")
                .trim()
                .to_string(),
        },
        Ok(out) => {
            let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let detail = if !msg.is_empty() { msg } else { err };
            DiagnosticItem {
                name: "container apiserver".into(),
                status: CheckStatus::Warn,
                detail: format!("{detail} (lance `container system start`)"),
            }
        }
        Err(e) => DiagnosticItem {
            name: "container apiserver".into(),
            status: CheckStatus::Missing,
            detail: e.to_string(),
        },
    }
}

fn check_resolvers() -> DiagnosticItem {
    let resolver_dir = Path::new("/etc/resolver");
    if !resolver_dir.exists() {
        return DiagnosticItem {
            name: "/etc/resolver".into(),
            status: CheckStatus::Warn,
            detail: "absent — lance `oasys dns setup oasys` pour configurer .oasys/.test".into(),
        };
    }

    let entries = match fs::read_dir(resolver_dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect::<Vec<_>>(),
        Err(e) => {
            return DiagnosticItem {
                name: "/etc/resolver".into(),
                status: CheckStatus::Warn,
                detail: format!("lecture impossible: {e}"),
            };
        }
    };

    if entries.iter().any(|n| n == "local") {
        return DiagnosticItem {
            name: "/etc/resolver".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "TLDs trouvés: {:?} (attention: 'local' entre en conflit avec mDNS)",
                entries
            ),
        };
    }

    DiagnosticItem {
        name: "/etc/resolver".into(),
        status: if entries.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        detail: if entries.is_empty() {
            "vide — lance `oasys dns setup oasys`".into()
        } else {
            format!("TLDs configurés: {}", entries.join(", "))
        },
    }
}

fn check_pki(paths: &OasysPaths) -> DiagnosticItem {
    let cert = paths.root_ca_cert();
    let key = paths.root_ca_key();
    if cert.exists() && key.exists() {
        DiagnosticItem {
            name: "Oasys Root CA".into(),
            status: CheckStatus::Ok,
            detail: cert.display().to_string(),
        }
    } else {
        DiagnosticItem {
            name: "Oasys Root CA".into(),
            status: CheckStatus::Warn,
            detail: "non initialisée — lance `oasys ca init`".into(),
        }
    }
}

fn check_lilia_internal_db(paths: &OasysPaths) -> DiagnosticItem {
    let db_path = paths.lilia_db_file();
    if !db_path.exists() {
        return DiagnosticItem {
            name: "LiliaDB internal".into(),
            status: CheckStatus::Warn,
            detail: "non initialisée — sera créée au premier `oasys init` / `dns` / `env`".into(),
        };
    }

    match InternalDb::open(paths).and_then(|db| db.integrity_check()) {
        Ok(true) => DiagnosticItem {
            name: "LiliaDB internal".into(),
            status: CheckStatus::Ok,
            detail: format!("{} (intégrité OK)", db_path.display()),
        },
        Ok(false) => DiagnosticItem {
            name: "LiliaDB internal".into(),
            status: CheckStatus::Warn,
            detail: format!("{} (integrity_check=false)", db_path.display()),
        },
        Err(e) => DiagnosticItem {
            name: "LiliaDB internal".into(),
            status: CheckStatus::Warn,
            detail: format!("erreur ouverture LiliaDB: {e}"),
        },
    }
}

fn run_capture(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Renders a clean terminal report.
pub fn print_report(report: &DoctorReport) {
    println!("Oasys Doctor — Diagnostic système");
    println!("  OS      : {}", report.host_os);
    println!("  Arch    : {} ({})", report.arch, report.cpu);
    println!(
        "  Ressources: {} cœurs, {} RAM",
        report.cores, report.memory_gb
    );
    println!();
    for item in &report.checks {
        let badge = match item.status {
            CheckStatus::Ok => "[OK]     ",
            CheckStatus::Warn => "[WARN]   ",
            CheckStatus::Missing => "[MISSING]",
        };
        println!("  {badge} {:<22} {}", item.name, item.detail);
    }
}
