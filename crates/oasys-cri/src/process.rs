use crate::config::{CriConfig, GUEST_KUBELET_ROOT, GUEST_SCRATCH};
use crate::error::{CriError, Result};
use crate::plan::EmptyDir;
use oasys_cri_proto::runtime::v1 as cri;
use oasys_image::RuntimeConfig;
use oasys_vmd_client::proto;

/// Point de montage du rootfs d'un conteneur dans la pod-vm.
pub fn rootfs_target(container_id: &str) -> String {
    format!("/run/oasys/rootfs/{container_id}")
}

/// Ligne de commande effective selon les règles Kubernetes :
/// `command` remplace l'ENTRYPOINT (et ignore le CMD de l'image), `args` remplace le CMD.
pub fn effective_args(image: &RuntimeConfig, command: &[String], args: &[String]) -> Vec<String> {
    let mut out = if command.is_empty() {
        image.entrypoint.clone()
    } else {
        command.to_vec()
    };
    if !args.is_empty() {
        out.extend(args.iter().cloned());
    } else if command.is_empty() {
        out.extend(image.cmd.iter().cloned());
    }
    out
}

/// Environnement : celui de l'image, surchargé clé par clé par celui du conteneur.
pub fn effective_env(image: &RuntimeConfig, envs: &[cri::KeyValue]) -> Vec<String> {
    let mut out: Vec<(String, String)> = image
        .env
        .iter()
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (kv.clone(), String::new()),
        })
        .collect();
    for kv in envs {
        let value = String::from_utf8_lossy(&kv.value).into_owned();
        match out.iter_mut().find(|(k, _)| *k == kv.key) {
            Some(slot) => slot.1 = value,
            None => out.push((kv.key.clone(), value)),
        }
    }
    if !out.iter().any(|(k, _)| k == "PATH") {
        out.push((
            "PATH".into(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ));
    }
    out.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

/// Utilisateur : `runAsUser`/`runAsGroup` priment sur le `USER` numérique de l'image.
/// Un `USER` nommé est résolu dans la VM par vminitd (`/etc/passwd` du rootfs).
pub fn effective_user(
    image: &RuntimeConfig,
    security: Option<&cri::LinuxContainerSecurityContext>,
) -> Result<proto::User> {
    let (image_user, image_group) = match image.user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (image.user.as_str(), None),
    };
    let mut user = proto::User::default();
    match image_user.parse::<u32>() {
        Ok(uid) => user.uid = uid,
        Err(_) if image_user.is_empty() => {}
        Err(_) => user.username = image.user.clone(),
    }
    if let Some(gid) = image_group.and_then(|g| g.parse::<u32>().ok()) {
        user.gid = gid;
    }
    if let Some(security) = security {
        if let Some(uid) = &security.run_as_user {
            user.uid = u32::try_from(uid.value).map_err(|_| {
                CriError::InvalidArgument(format!("runAsUser {} invalide", uid.value))
            })?;
            user.username.clear();
        }
        if !security.run_as_username.is_empty() {
            user.username = security.run_as_username.clone();
        }
        if let Some(gid) = &security.run_as_group {
            user.gid = u32::try_from(gid.value).map_err(|_| {
                CriError::InvalidArgument(format!("runAsGroup {} invalide", gid.value))
            })?;
        }
        user.additional_gids = security
            .supplemental_groups
            .iter()
            .filter_map(|g| u32::try_from(*g).ok())
            .collect();
    }
    Ok(user)
}

/// Segment des emptyDir dans l'arborescence du kubelet.
const EMPTY_DIR_SEGMENT: &str = "/volumes/kubernetes.io~empty-dir/";

/// Un emptyDir n'est vu que par son pod : il vit sur le disque scratch de la pod-vm
/// (ext4 local, ADR-009) et non sur le partage virtiofs du kubelet.
fn scratch_source(host_path: &str) -> Option<String> {
    let rest = host_path
        .strip_prefix(GUEST_KUBELET_ROOT)?
        .strip_prefix("/pods/")?;
    let (_, name) = rest.split_once(EMPTY_DIR_SEGMENT)?;
    crate::plan::scratch_dir(name).map(|dir| format!("{GUEST_SCRATCH}{dir}"))
}

/// emptyDir du disque scratch que ces montages utilisent (repli sans le Pod de l'API : le
/// montage CRI ne dit pas le `medium`, tous sont donc sur disque).
pub fn scratch_directories(mounts: &[proto::ProcessMount]) -> Vec<EmptyDir> {
    mounts
        .iter()
        .filter(|mount| mount.ensure_source)
        .filter_map(|mount| mount.source.strip_prefix(GUEST_SCRATCH))
        .map(|dir| EmptyDir::on_disk(dir.to_string()))
        .collect()
}

/// Valide et traduit les montages kubelet (I3) : seuls les chemins partagés sont acceptés,
/// et ils sont identiques dans la node-vm et dans la pod-vm. Les emptyDir sont redirigés vers
/// le disque scratch de la VM.
pub fn container_mounts(
    config: &CriConfig,
    mounts: &[cri::Mount],
) -> Result<Vec<proto::ProcessMount>> {
    mounts
        .iter()
        .map(|mount| {
            if mount.image.is_some() {
                return Err(CriError::Unimplemented {
                    method: "CreateContainer",
                    reason: "volumes de type image (ADR-005)",
                });
            }
            if let Some(source) = scratch_source(&mount.host_path) {
                return Ok(proto::ProcessMount {
                    source,
                    destination: mount.container_path.clone(),
                    read_only: mount.readonly,
                    ensure_source: true,
                });
            }
            if config.guest_to_host(&mount.host_path).is_none() {
                return Err(CriError::InvalidArgument(format!(
                    "montage {} refusé : seuls /var/lib/kubelet, /var/log/pods et /var/lib/oasys/hostpaths sont partagés avec les pod-vm",
                    mount.host_path
                )));
            }
            Ok(proto::ProcessMount {
                source: mount.host_path.clone(),
                destination: mount.container_path.clone(),
                read_only: mount.readonly,
                ensure_source: false,
            })
        })
        .collect()
}

/// Signal d'arrêt : celui demandé par le kubelet, sinon `STOPSIGNAL` de l'image, sinon SIGTERM.
pub fn stop_signal(requested: i32, image: &RuntimeConfig) -> i32 {
    if requested > 0 {
        return requested;
    }
    let name = image.stop_signal.trim_start_matches("SIG");
    if let Ok(number) = name.parse::<i32>() {
        return number;
    }
    match name {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "KILL" => 9,
        "USR1" => 10,
        "USR2" => 12,
        "WINCH" => 28,
        "PWR" => 30,
        _ => 15,
    }
}

/// Spécification du processus principal d'un conteneur.
pub struct ContainerProcess<'a> {
    pub sandbox_id: &'a str,
    pub container_id: &'a str,
    pub hostname: &'a str,
    pub log_path_host: String,
    pub image: &'a RuntimeConfig,
    pub config: &'a cri::ContainerConfig,
    pub mounts: Vec<proto::ProcessMount>,
}

pub fn container_process(input: ContainerProcess<'_>) -> Result<proto::ProcessSpec> {
    let config = input.config;
    let args = effective_args(input.image, &config.command, &config.args);
    if args.is_empty() {
        return Err(CriError::InvalidArgument(
            "aucune commande : ni command/args ni ENTRYPOINT/CMD dans l'image".into(),
        ));
    }
    let linux = config.linux.as_ref();
    let security = linux.and_then(|l| l.security_context.as_ref());
    let resources = linux.and_then(|l| l.resources.as_ref());
    let capabilities = security.and_then(|s| s.capabilities.as_ref());
    let cwd = if config.working_dir.is_empty() {
        if input.image.working_dir.is_empty() {
            "/".to_string()
        } else {
            input.image.working_dir.clone()
        }
    } else {
        config.working_dir.clone()
    };
    Ok(proto::ProcessSpec {
        vm_id: input.sandbox_id.into(),
        process_id: input.container_id.into(),
        container_id: input.container_id.into(),
        args,
        env: effective_env(input.image, &config.envs),
        cwd,
        user: Some(effective_user(input.image, security)?),
        terminal: config.tty,
        rootfs_target: rootfs_target(input.container_id),
        mounts: input.mounts,
        log_path: input.log_path_host,
        hostname: input.hostname.into(),
        add_capabilities: capabilities
            .map(|c| c.add_capabilities.clone())
            .unwrap_or_default(),
        drop_capabilities: capabilities
            .map(|c| c.drop_capabilities.clone())
            .unwrap_or_default(),
        read_only_rootfs: security.is_some_and(|s| s.readonly_rootfs),
        no_new_privileges: security.is_some_and(|s| s.no_new_privs),
        memory_limit_bytes: resources
            .map(|r| u64::try_from(r.memory_limit_in_bytes).unwrap_or(0))
            .unwrap_or(0),
        cpu_quota_us: resources
            .map(|r| u64::try_from(r.cpu_quota).unwrap_or(0))
            .unwrap_or(0),
        cpu_period_us: resources
            .map(|r| u64::try_from(r.cpu_period).unwrap_or(0))
            .unwrap_or(0),
        privileged: security.is_some_and(|s| s.privileged),
    })
}

/// Processus d'exec dans un conteneur : hérite de l'environnement et de l'utilisateur du principal.
pub fn exec_process(
    main: &proto::ProcessSpec,
    exec_id: &str,
    cmd: Vec<String>,
    tty: bool,
) -> proto::ProcessSpec {
    proto::ProcessSpec {
        vm_id: main.vm_id.clone(),
        process_id: exec_id.into(),
        container_id: main.container_id.clone(),
        // vminitd résout l'utilisateur de l'exec dans la racine du conteneur visé.
        rootfs_target: main.rootfs_target.clone(),
        args: cmd,
        env: main.env.clone(),
        cwd: main.cwd.clone(),
        user: main.user.clone(),
        terminal: tty,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> RuntimeConfig {
        RuntimeConfig {
            entrypoint: vec!["/entry.sh".into()],
            cmd: vec!["serve".into(), "--port=80".into()],
            env: vec!["PATH=/bin".into(), "MODE=prod".into()],
            working_dir: "/app".into(),
            user: "101:102".into(),
            stop_signal: "SIGQUIT".into(),
            ..Default::default()
        }
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn kubernetes_command_semantics() {
        let img = image();
        assert_eq!(
            effective_args(&img, &[], &[]),
            strings(&["/entry.sh", "serve", "--port=80"])
        );
        assert_eq!(
            effective_args(&img, &[], &strings(&["debug"])),
            strings(&["/entry.sh", "debug"])
        );
        assert_eq!(
            effective_args(&img, &strings(&["sh"]), &[]),
            strings(&["sh"])
        );
        assert_eq!(
            effective_args(&img, &strings(&["sh", "-c"]), &strings(&["true"])),
            strings(&["sh", "-c", "true"])
        );
    }

    #[test]
    fn env_overrides_image_values() {
        let env = effective_env(
            &image(),
            &[
                cri::KeyValue {
                    key: "MODE".into(),
                    value: b"dev".to_vec(),
                },
                cri::KeyValue {
                    key: "EXTRA".into(),
                    value: b"1".to_vec(),
                },
            ],
        );
        assert_eq!(env, strings(&["PATH=/bin", "MODE=dev", "EXTRA=1"]));
        assert!(
            effective_env(&RuntimeConfig::default(), &[])[0].starts_with("PATH=/usr/local/sbin")
        );
    }

    #[test]
    fn security_context_overrides_image_user() {
        let img = image();
        let from_image = effective_user(&img, None).expect("user");
        assert_eq!((from_image.uid, from_image.gid), (101, 102));
        let security = cri::LinuxContainerSecurityContext {
            run_as_user: Some(cri::Int64Value { value: 1000 }),
            run_as_group: Some(cri::Int64Value { value: 3000 }),
            supplemental_groups: vec![4000],
            ..Default::default()
        };
        let user = effective_user(&img, Some(&security)).expect("user");
        assert_eq!(
            (user.uid, user.gid, user.additional_gids),
            (1000, 3000, vec![4000])
        );
        let named = RuntimeConfig {
            user: "nginx".into(),
            ..Default::default()
        };
        assert_eq!(
            effective_user(&named, None).expect("user").username,
            "nginx"
        );
    }

    #[test]
    fn stop_signals() {
        assert_eq!(stop_signal(0, &image()), 3);
        assert_eq!(stop_signal(9, &image()), 9);
        assert_eq!(stop_signal(0, &RuntimeConfig::default()), 15);
    }

    #[test]
    fn privileged_containers_are_flagged_for_their_vm() {
        let config = cri::ContainerConfig {
            linux: Some(cri::LinuxContainerConfig {
                security_context: Some(cri::LinuxContainerSecurityContext {
                    privileged: true,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let result = container_process(ContainerProcess {
            sandbox_id: "s",
            container_id: "c",
            hostname: "h",
            log_path_host: String::new(),
            image: &image(),
            config: &config,
            mounts: vec![],
        });
        assert!(result.expect("privileged").privileged);
    }

    #[test]
    fn empty_dirs_move_to_the_scratch_disk() {
        let base = "/var/lib/kubelet/pods/uid/volumes";
        assert_eq!(
            scratch_source(&format!("{base}/kubernetes.io~empty-dir/docker-sock")).as_deref(),
            Some("/run/oasys/scratch/empty-dir/docker-sock")
        );
        assert_eq!(
            scratch_source(&format!("{base}/kubernetes.io~configmap/cfg")),
            None
        );
        assert_eq!(
            scratch_source(&format!("{base}/kubernetes.io~empty-dir/../x")),
            None
        );
        assert_eq!(scratch_source("/etc/kubernetes.io~empty-dir/x"), None);
    }

    #[test]
    fn scratch_directories_come_from_empty_dir_mounts() {
        let config = crate::config::tests::config();
        let mounts = container_mounts(
            &config,
            &[
                cri::Mount {
                    host_path: "/var/lib/kubelet/pods/uid/volumes/kubernetes.io~empty-dir/run"
                        .into(),
                    container_path: "/run".into(),
                    ..Default::default()
                },
                cri::Mount {
                    host_path: "/var/lib/kubelet/pods/uid/etc-hosts".into(),
                    container_path: "/etc/hosts".into(),
                    ..Default::default()
                },
            ],
        )
        .expect("mounts");
        assert_eq!(
            scratch_directories(&mounts),
            [EmptyDir::on_disk("/empty-dir/run".into())]
        );
    }

    #[test]
    fn exec_joins_the_main_container_root() {
        let main = proto::ProcessSpec {
            vm_id: "sandbox".into(),
            process_id: "app".into(),
            container_id: "app".into(),
            rootfs_target: "/run/oasys/containers/app/rootfs".into(),
            env: vec!["PATH=/bin".into()],
            user: Some(proto::User {
                uid: 1000,
                ..Default::default()
            }),
            ..Default::default()
        };
        let exec = exec_process(&main, "exec-1", vec!["sh".into()], true);
        assert_eq!(exec.process_id, "exec-1");
        assert_eq!(exec.container_id, "app");
        assert_eq!(exec.rootfs_target, main.rootfs_target);
        assert_eq!(exec.env, main.env);
        assert_eq!(exec.user, main.user);
        assert!(exec.terminal);
        assert!(
            exec.log_path.is_empty(),
            "un exec n'écrit pas dans le journal CRI"
        );
    }
}
