//! Briques d'`oasys cri` : arborescence `~/.oasys/cri`, démons hôte (oasys-vmd, oasys-cri,
//! oasys-csi) et VM d'infrastructure (control plane, nœud) pilotées directement via oasys-vmd.

use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use oasys_cri_state::CriStore;
use oasys_image::{Ext4Builder, ImageRecord, ImageReference, ImageStore, Puller, RegistryAuth};
use oasys_vmd_client::{VmdClient, proto};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Label des VM d'infrastructure (jamais réconciliées par oasys-cri, qui ne gère que `oasys.dev/cri`).
pub const INFRA_LABEL: &str = "oasys.dev/infra";
pub const DAEMONS: [&str; 4] = [
    "oasys-csi-registration",
    "oasys-csi",
    "oasys-cri",
    "oasys-vmd",
];

/// Arborescence `~/.oasys/cri`.
#[derive(Debug, Clone)]
pub struct CriLayout {
    pub root: PathBuf,
}

impl CriLayout {
    pub fn new(paths: &OasysPaths) -> Self {
        Self {
            root: paths.root.join("cri"),
        }
    }
    pub fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
    pub fn socket(&self, name: &str) -> PathBuf {
        self.dir("run").join(format!("{name}.sock"))
    }
    pub fn pid_file(&self, daemon: &str) -> PathBuf {
        self.dir("run").join(format!("{daemon}.pid"))
    }
    pub fn log_file(&self, name: &str) -> PathBuf {
        self.dir("logs").join(format!("{name}.log"))
    }
    pub fn kubeconfig(&self) -> PathBuf {
        self.root.join("kubeconfig")
    }
    pub fn guest(&self, file: &str) -> PathBuf {
        self.dir("guest").join(file)
    }

    pub fn ensure(&self) -> Result<()> {
        // Les deux dossiers de plugins servent de points de montage aux sockets relayés de la node-vm.
        for dir in [
            "run",
            "logs",
            "pki",
            "cp",
            "node",
            "guest",
            "infra",
            "pod-logs",
            "hostpaths",
            "volumes",
            "snapshots",
            "kubelet/plugins/oasys.dev",
            "kubelet/plugins_registry",
        ] {
            let path = self.dir(dir);
            std::fs::create_dir_all(&path)
                .with_context(|| format!("création de {}", path.display()))?;
        }
        Ok(())
    }
}

/// Binaire d'un démon : option explicite, `~/.oasys/bin`, à côté d'`oasys`, puis `$PATH`.
pub fn find_binary(paths: &OasysPaths, name: &str, explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let mut candidates = vec![paths.root.join("bin").join(name)];
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        candidates.push(dir.join(name));
    }
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|dir| dir.join(name)));
    }
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .with_context(|| format!("binaire {name} introuvable (~/.oasys/bin, dossier d'oasys ou $PATH) — voir docs/oasys-cri/RUNBOOK.md"))
}

fn alive(pid: i32) -> bool {
    // SAFETY: kill(pid, 0) ne délivre aucun signal, il teste seulement l'existence du processus.
    pid > 0 && unsafe { libc::kill(pid, 0) } == 0
}

/// PID du démon s'il tourne encore.
pub fn daemon_pid(layout: &CriLayout, daemon: &str) -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(layout.pid_file(daemon))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    alive(pid).then_some(pid)
}

pub(crate) fn socket_ready(path: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// Démarre un démon détaché (groupe de processus propre, journal dans `logs/`) et attend son socket.
pub fn start_daemon(
    layout: &CriLayout,
    daemon: &str,
    binary: &Path,
    args: &[String],
    socket: &Path,
) -> Result<i32> {
    if let Some(pid) = daemon_pid(layout, daemon)
        && socket_ready(socket)
    {
        return Ok(pid);
    }
    let log_path = layout.log_file(daemon);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("ouverture de {}", log_path.display()))?;
    let mut child = {
        use std::os::unix::process::CommandExt;
        Command::new(binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .process_group(0)
            .spawn()
            .with_context(|| format!("lancement de {}", binary.display()))?
    };
    let pid = child.id() as i32;
    std::fs::write(layout.pid_file(daemon), pid.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if socket_ready(socket) {
            return Ok(pid);
        }
        // Pas `alive` : un enfant terminé répond encore tant que personne ne l'a attendu.
        if child.try_wait()?.is_some() {
            bail!(
                "{daemon} s'est arrêté au démarrage — journal : {}",
                log_path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    bail!(
        "{daemon} n'a pas ouvert {} en 30 s — journal : {}",
        socket.display(),
        log_path.display()
    )
}

/// SIGTERM, attente 10 s, puis SIGKILL. Renvoie vrai si un processus a été arrêté.
pub fn stop_daemon(layout: &CriLayout, daemon: &str) -> bool {
    let Some(pid) = daemon_pid(layout, daemon) else {
        let _ = std::fs::remove_file(layout.pid_file(daemon));
        return false;
    };
    // SAFETY: envoi de signaux à un PID lu dans notre fichier de PID et vérifié vivant.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    if alive(pid) {
        // SAFETY: idem, le processus n'a pas réagi à SIGTERM.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let _ = std::fs::remove_file(layout.pid_file(daemon));
    true
}

/// Termine uniquement les services XPC Virtualization orphelins qui gardent un disque Oasys
/// ouvert après l'arrêt d'oasys-vmd. Cela évite que la recréation d'une VM échoue avec
/// `The storage device attachment is invalid.` après un crash ou une veille du Mac.
///
/// Le filtre est volontairement très étroit : le processus doit être un helper Apple
/// Virtualization, enfant de launchd (PPID 1) et tenir un fichier `.ext4` sous l'infrastructure
/// Oasys. Aucun processus utilisateur ou disque hors de `~/.oasys/cri/infra` n'est concerné.
pub fn terminate_orphaned_vm_helpers(layout: &CriLayout) -> Result<Vec<i32>> {
    let mut disks = Vec::new();
    collect_ext4_files(&layout.dir("infra"), &mut disks)?;
    if disks.is_empty() {
        return Ok(Vec::new());
    }

    let output = Command::new("/usr/sbin/lsof")
        .arg("-t")
        .args(&disks)
        .output()
        .context("recherche des helpers Virtualization tenant les disques Oasys")?;
    // lsof retourne 1 lorsqu'aucun fichier demandé n'est ouvert.
    if !output.status.success() && output.status.code() != Some(1) {
        bail!("lsof sur les disques Oasys a échoué ({})", output.status);
    }
    let pids: HashSet<i32> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|pid| pid.trim().parse().ok())
        .collect();
    let mut orphaned = Vec::new();
    for pid in pids {
        let output = Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "ppid=", "-o", "command="])
            .output()
            .with_context(|| format!("inspection du helper Virtualization {pid}"))?;
        let line = String::from_utf8_lossy(&output.stdout);
        let Some((ppid, command)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        if ppid.trim() == "1" && is_virtualization_vm_helper(command.trim()) {
            orphaned.push(pid);
        }
    }
    orphaned.sort_unstable();
    if orphaned.is_empty() {
        return Ok(orphaned);
    }

    for &pid in &orphaned {
        // SAFETY: PID obtenu de lsof, contrôlé par le filtre strict ci-dessus.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while orphaned.iter().any(|&pid| alive(pid)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    for &pid in orphaned.iter().filter(|&&pid| alive(pid)) {
        // SAFETY: même processus explicitement identifié, après expiration de SIGTERM.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    Ok(orphaned)
}

fn is_virtualization_vm_helper(command: &str) -> bool {
    command.contains("/System/Library/Frameworks/Virtualization.framework/")
        && command.contains("com.apple.Virtualization.VirtualMachine")
}

fn collect_ext4_files(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_ext4_files(&path, files)?;
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "ext4") {
            files.push(path);
        }
    }
    Ok(())
}

fn sysctl_u64(name: &str) -> Result<u64> {
    let key = std::ffi::CString::new(name)?;
    let mut value: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    // SAFETY: tampon de 8 octets aligné pour un entier 64 bits, taille passée par pointeur.
    let status = unsafe {
        libc::sysctlbyname(
            key.as_ptr(),
            (&mut value as *mut u64).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        bail!("sysctl {name}: {}", std::io::Error::last_os_error());
    }
    Ok(value)
}

/// (CPU, mémoire en MiB) de l'hôte.
pub fn host_resources() -> Result<(u32, u64)> {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get() as u32);
    Ok((cpus, sysctl_u64("hw.memsize")? / (1024 * 1024)))
}

/// Télécharge l'image, ou reprend celle du store si le registre ne répond pas : un tag réutilisé
/// désigne ainsi toujours la dernière image poussée, sans retélécharger ses couches.
pub(crate) async fn pull_or_cached(puller: &Puller, reference: &str) -> Result<ImageRecord> {
    let parsed = ImageReference::parse(reference)?;
    match puller.pull(&parsed, &RegistryAuth::Anonymous).await {
        Ok(record) => Ok(record),
        Err(error) => match puller.store().resolve(reference)? {
            Some(record) => {
                eprintln!("registre injoignable pour {reference}, image en cache : {error}");
                Ok(record)
            }
            None => Err(error).with_context(|| format!("téléchargement de {reference}")),
        },
    }
}

pub(crate) struct VmdBuilder(pub(crate) VmdClient);

impl Ext4Builder for VmdBuilder {
    async fn build(
        &self,
        layers: Vec<(PathBuf, String)>,
        output: PathBuf,
        capacity_bytes: u64,
    ) -> Result<(), String> {
        let request = proto::BuildRootfsRequest {
            layers: layers
                .into_iter()
                .map(|(path, media_type)| proto::Layer {
                    path: path.display().to_string(),
                    media_type,
                })
                .collect(),
            output_path: output.display().to_string(),
            capacity_bytes,
            directories: vec![],
        };
        self.0
            .build_rootfs(request)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Processus principal d'une VM d'infrastructure.
pub struct InfraProcess {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub mounts: Vec<(String, String, bool)>,
    /// Profil privilégié dans la VM (toutes capabilities, /proc/sys et /sys en écriture).
    pub privileged: bool,
    /// Capabilities ajoutées au profil par défaut (sans objet si `privileged`).
    pub capabilities: Vec<String>,
}

/// VM d'infrastructure : une image, un disque persistant, un processus, des relais vsock.
pub struct InfraVm {
    pub id: String,
    pub image: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    /// Partages virtiofs (hôte, invité, lecture seule).
    pub shares: Vec<(PathBuf, String, bool)>,
    /// Relais (port vsock, socket hôte, socket invité).
    pub relays: Vec<(u32, PathBuf, String)>,
    /// Disques de données persistants, indépendants de l'image (survivent aux mises à jour).
    pub data_disks: Vec<DataDisk>,
    /// Rootfs de l'image `oasys/tools` : `e2fsck` y vérifie les disques de données (ADR-019).
    pub tools: PathBuf,
    pub process: InfraProcess,
}

/// Disque ext4 de données d'une VM d'infrastructure, créé vide une seule fois.
pub struct DataDisk {
    /// Identifiant court : fichier `infra/data/<vm>-<id>.ext4`, monté sur `/run/oasys/data/<id>`.
    pub id: String,
    pub capacity_bytes: u64,
}

impl DataDisk {
    /// Point de montage du disque dans la VM (source des montages du processus).
    pub fn guest_path(id: &str) -> String {
        format!("/run/oasys/data/{id}")
    }

    fn disk_id(&self) -> String {
        format!("d-{}", self.id)
    }
}

/// Accès à oasys-vmd et au store d'images des VM d'infrastructure (`~/.oasys/cri/infra`).
pub struct Infra {
    pub vmd: VmdClient,
    images: ImageStore,
    puller: Puller,
    layout: CriLayout,
}

impl Infra {
    pub async fn open(layout: &CriLayout, registry: &str) -> Result<Self> {
        let vmd = VmdClient::connect(layout.socket("vmd"))
            .await
            .context("connexion à oasys-vmd")?;
        let infra = layout.dir("infra");
        let store = Arc::new(CriStore::open(&infra.join("state.lilia"))?);
        let images = ImageStore::new(infra.join("images"), store)?;
        let puller = Puller::new(images.clone(), Some(registry.to_string()));
        Ok(Self {
            vmd,
            images,
            puller,
            layout: layout.clone(),
        })
    }

    /// Les images d'infrastructure viennent du registre local et gardent leur tag d'une version à
    /// l'autre (`oasys upgrade` les reconstruit).
    async fn image(&self, reference: &str) -> Result<ImageRecord> {
        pull_or_cached(&self.puller, reference)
            .await
            .context("guest/build-images.sh a-t-il poussé les images invitées ?")
    }

    /// Vrai si la VM d'infrastructure `id` tourne.
    /// `None` si la VM est inconnue d'oasys-vmd, sinon vrai si elle s'est arrêtée.
    pub async fn stopped(&self, id: &str) -> Result<Option<bool>> {
        let vms = self
            .vmd
            .list_vms(HashMap::from([(INFRA_LABEL.to_string(), id.to_string())]))
            .await?;
        Ok(vms
            .first()
            .map(|info| info.state != proto::VmState::Running as i32))
    }

    /// Rootfs ext4 de l'image, partagé en lecture seule (disque d'outils).
    pub async fn image_disk(&self, reference: &str) -> Result<PathBuf> {
        let image = self.image(reference).await?;
        Ok(self
            .images
            .ensure_rootfs(&image, &VmdBuilder(self.vmd.clone()))
            .await?)
    }

    pub async fn list(&self) -> Result<Vec<proto::VmInfo>> {
        Ok(self.vmd.list_vms(HashMap::new()).await?)
    }

    /// Démarre la VM si elle ne tourne pas. Renvoie vrai si elle a été (re)démarrée.
    pub async fn ensure_running(&self, vm: &InfraVm) -> Result<bool> {
        let existing = self
            .vmd
            .list_vms(HashMap::from([(INFRA_LABEL.to_string(), vm.id.clone())]))
            .await?;
        if existing
            .iter()
            .any(|info| info.state == proto::VmState::Running as i32)
        {
            return Ok(false);
        }
        if !existing.is_empty() {
            self.vmd.delete_vm(&vm.id).await?;
        }
        let image = self.image(&vm.image).await?;
        self.images
            .ensure_rootfs(&image, &VmdBuilder(self.vmd.clone()))
            .await?;
        // Racine jetable, reclonée à chaque démarrage (comme celle d'un conteneur) : les données
        // durables sont sur les disques de données, et une racine abîmée par un arrêt brutal
        // ne survit pas au redémarrage.
        let sandbox = self.images.sandbox_dir(&vm.id);
        if sandbox.exists() {
            remove_main_disks(&sandbox)?;
        }
        let disk_name = format!("main-{}", &image.id["sha256:".len()..][..12]);
        let disk = self.images.clone_rootfs(&image, &vm.id, &disk_name)?;
        let mut disks = vec![
            proto::Disk {
                id: "oasys-tools".into(),
                host_path: vm.tools.display().to_string(),
                read_only: true,
            },
            proto::Disk {
                id: "c-main".into(),
                host_path: disk.display().to_string(),
                read_only: false,
            },
        ];
        for data in &vm.data_disks {
            let path = self.data_disk(&vm.id, data).await?;
            disks.push(proto::Disk {
                id: data.disk_id(),
                host_path: path.display().to_string(),
                read_only: false,
            });
        }
        let spec = proto::VmSpec {
            id: vm.id.clone(),
            cpus: vm.cpus,
            memory_mib: vm.memory_mib,
            kernel: self.layout.guest("vmlinux").display().to_string(),
            initfs: self.layout.guest("initfs.ext4").display().to_string(),
            mounts: vm
                .shares
                .iter()
                .map(|(host, guest, read_only)| proto::Mount {
                    host_path: host.display().to_string(),
                    guest_path: guest.clone(),
                    read_only: *read_only,
                })
                .collect(),
            nics: vec![proto::Nic {
                name: "eth0".into(),
                network: "oasys-pods".into(),
                mac_address: String::new(),
                address_cidr: format!("{}/{}", vm.ip, vm.prefix_len),
                gateway: vm.gateway.to_string(),
            }],
            vsock_ports: vm.relays.iter().map(|(port, _, _)| *port).collect(),
            labels: HashMap::from([(INFRA_LABEL.to_string(), vm.id.clone())]),
            rosetta: false,
            disks,
            dns_servers: vec![vm.gateway.to_string()],
            dns_search: vec![],
            hostname: vm.id.clone(),
            guest_os: proto::GuestOs::Linux as i32,
            boot: None,
            display: None,
        };
        self.vmd.create_vm(spec).await?;
        if let Err(error) = self.start(vm).await {
            // Une VM démarrée sans son processus passerait pour saine à l'essai suivant, qui
            // attendrait l'apiserver au lieu de redonner la cause (disque abîmé…).
            if let Err(cleanup) = self.vmd.delete_vm(&vm.id).await {
                eprintln!("suppression de la VM {} impossible : {cleanup}", vm.id);
            }
            return Err(error).with_context(|| format!("démarrage de la VM {}", vm.id));
        }
        Ok(true)
    }

    /// Démarre la VM créée, monte ses disques et lance son processus.
    async fn start(&self, vm: &InfraVm) -> Result<()> {
        self.vmd.start_vm(&vm.id).await?;
        for (port, host, guest) in &vm.relays {
            self.vmd
                .relay_vsock(proto::RelayVsockRequest {
                    vm_id: vm.id.clone(),
                    port: *port,
                    host_unix_path: host.display().to_string(),
                    guest_unix_path: guest.clone(),
                })
                .await?;
        }
        for data in &vm.data_disks {
            self.vmd
                .mount_rootfs(proto::MountRootfsRequest {
                    vm_id: vm.id.clone(),
                    container_id: format!("oasys-data-{}", data.id),
                    disk_id: data.disk_id(),
                    target: DataDisk::guest_path(&data.id),
                    tmpfs: vec![],
                })
                .await?;
        }
        let target = "/run/oasys/rootfs/main".to_string();
        self.vmd
            .mount_rootfs(proto::MountRootfsRequest {
                vm_id: vm.id.clone(),
                container_id: "main".into(),
                disk_id: "c-main".into(),
                target: target.clone(),
                tmpfs: vec![],
            })
            .await?;
        self.vmd
            .spawn(proto::ProcessSpec {
                vm_id: vm.id.clone(),
                process_id: "main".into(),
                container_id: "main".into(),
                args: vm.process.args.clone(),
                env: vm.process.env.clone(),
                cwd: "/".into(),
                user: Some(proto::User::default()),
                rootfs_target: target,
                mounts: vm
                    .process
                    .mounts
                    .iter()
                    .map(|(source, destination, read_only)| proto::ProcessMount {
                        source: source.clone(),
                        destination: destination.clone(),
                        read_only: *read_only,
                        // Les sources locales à la VM (/run/oasys/…) n'existent pas au boot.
                        ensure_source: true,
                    })
                    .collect(),
                log_path: self.layout.log_file(&vm.id).display().to_string(),
                hostname: vm.id.clone(),
                privileged: vm.process.privileged,
                add_capabilities: vm.process.capabilities.clone(),
                ..Default::default()
            })
            .await?;
        Ok(())
    }

    /// Disque de données `infra/data/<vm>-<id>.ext4`, créé vide (ext4 creux) au premier usage.
    async fn data_disk(&self, vm_id: &str, data: &DataDisk) -> Result<PathBuf> {
        let dir = self.layout.dir("infra").join("data");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{vm_id}-{}.ext4", data.id));
        if !path.exists() {
            self.vmd
                .build_rootfs(proto::BuildRootfsRequest {
                    layers: vec![],
                    output_path: path.display().to_string(),
                    capacity_bytes: data.capacity_bytes,
                    directories: vec![],
                })
                .await?;
        }
        Ok(path)
    }

    /// Arrête et supprime toutes les VM, celles d'infrastructure d'abord : leurs disques de données
    /// doivent être démontés avant que launchd ou l'arrêt du Mac n'interrompe la suite. Une VM en
    /// échec n'empêche pas d'arrêter les autres.
    pub async fn delete_all(&self) -> Result<usize> {
        let mut specs: Vec<_> = self
            .list()
            .await?
            .into_iter()
            .filter_map(|vm| vm.spec)
            .collect();
        infra_first(&mut specs);
        let mut failures = Vec::new();
        for spec in &specs {
            // `DeleteVm` arrête d'abord la VM si elle tourne.
            if let Err(error) = self.vmd.delete_vm(&spec.id).await {
                failures.push(format!("{} : {error}", spec.id));
            }
        }
        if !failures.is_empty() {
            bail!("{}", failures.join(" ; "));
        }
        Ok(specs.len())
    }
}

/// VM d'infrastructure en tête, l'ordre étant conservé par ailleurs.
fn infra_first(specs: &mut [proto::VmSpec]) {
    specs.sort_by_key(|spec| !spec.labels.contains_key(INFRA_LABEL));
}

/// Supprime les clones racine `main-*.ext4` (image courante comme images précédentes).
fn remove_main_disks(dir: &std::path::Path) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name.starts_with("main-") && name.ends_with(".ext4") {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_clones_are_removed_and_other_disks_kept() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["main-aaa.ext4", "main-bbb.ext4", "scratch.ext4"] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        remove_main_disks(dir.path()).unwrap();
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["scratch.ext4"]);
    }

    #[test]
    fn infrastructure_vms_are_stopped_before_pods() {
        let spec = |id: &str, label: &str| proto::VmSpec {
            id: id.into(),
            labels: HashMap::from([(label.to_string(), String::new())]),
            ..Default::default()
        };
        let mut specs = [
            spec("0a", "oasys.dev/cri"),
            spec("oasys-cp", INFRA_LABEL),
            spec("f3", "oasys.dev/cri"),
            spec("oasys-node", INFRA_LABEL),
        ];
        infra_first(&mut specs);
        let ids: Vec<_> = specs.iter().map(|spec| spec.id.as_str()).collect();
        assert_eq!(ids, ["oasys-cp", "oasys-node", "0a", "f3"]);
    }

    #[test]
    fn layout_paths() {
        let layout = CriLayout {
            root: PathBuf::from("/h/.oasys/cri"),
        };
        assert_eq!(
            layout.socket("cri"),
            PathBuf::from("/h/.oasys/cri/run/cri.sock")
        );
        assert_eq!(
            layout.pid_file("oasys-vmd"),
            PathBuf::from("/h/.oasys/cri/run/oasys-vmd.pid")
        );
        assert_eq!(
            layout.guest("vmlinux"),
            PathBuf::from("/h/.oasys/cri/guest/vmlinux")
        );
    }

    #[test]
    fn host_resources_are_detected() {
        let (cpus, memory_mib) = host_resources().expect("sysctl");
        assert!(cpus >= 1);
        assert!(memory_mib >= 1024);
    }

    #[test]
    fn dead_daemons_are_not_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layout = CriLayout {
            root: dir.path().to_path_buf(),
        };
        layout.ensure().expect("layout");
        std::fs::write(layout.pid_file("oasys-vmd"), "999999").expect("pid");
        assert_eq!(daemon_pid(&layout, "oasys-vmd"), None);
        assert!(!stop_daemon(&layout, "oasys-vmd"));
        assert!(!layout.pid_file("oasys-vmd").exists());
    }

    #[test]
    fn recognizes_only_apple_virtualization_vm_helpers() {
        assert!(is_virtualization_vm_helper(
            "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine"
        ));
        assert!(!is_virtualization_vm_helper("/usr/bin/some-user-process"));
        assert!(!is_virtualization_vm_helper(
            "/System/Library/Frameworks/Virtualization.framework/Versions/A/Virtualization"
        ));
    }
}
