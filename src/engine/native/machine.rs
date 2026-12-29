//! One application is one micro-VM: its image, its disks and its only process.

use super::metrics::TARGETS;
use super::rollout::{application, machine_name};
use super::spec::{AppSpec, FILES};
use super::store::{Layout, TARGETS_FILE, VMD, app_key, create_dir, remove};
use crate::cri_infra::{
    VmdBuilder, daemon_pid, find_binary, pull_or_cached, socket_ready, start_daemon,
};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use oasys_cri_state::CriStore;
use oasys_image::{ImageRecord, ImageStore, Puller};
use oasys_net::Ipam;
use oasys_vmd_client::{VmdClient, VmdError, pod_vm_overhead_mib, proto};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OnceCell};

/// Private to this engine: `oasys cri` uses 10.244.0.0/16.
const SUBNETS: [Ipv4Net; 10] = [
    subnet(245),
    subnet(246),
    subnet(247),
    subnet(248),
    subnet(249),
    subnet(250),
    subnet(251),
    subnet(252),
    subnet(253),
    subnet(254),
];
const REGISTRY: &str = "127.0.0.1:5050";
/// Label of every machine, whose value is the application's `app_key`.
const APP_LABEL: &str = "oasys.dev/native";
const FINGERPRINT_LABEL: &str = "oasys.dev/fingerprint";
const STOP_SIGNAL_LABEL: &str = "oasys.dev/stop-signal";
/// Container and process identifier: a machine runs a single application.
pub const APP: &str = "app";
const ROOT_DISK: &str = "root";
const CACHE_DISK: &str = "cache";
/// Prefix known to oasys-vmd: a mere data disk, without DNS configuration.
const CACHE_CONTAINER: &str = "oasys-data-cache";
const DATA_DISK: &str = "data";
/// The same prefix also has oasys-vmd check the disk before mounting it, and unmount it cleanly.
const DATA_CONTAINER: &str = "oasys-data-service";
/// Directory of the data disk that the application gets, next to `lost+found`.
const DATA_DIRECTORY: &str = "service";
/// Disk vmd mounts by itself, from which it runs `nft`.
const TOOLS_DISK: &str = "oasys-tools";
pub const GUEST_ROOTFS: &str = "/run/oasys/rootfs/app";
const GUEST_CACHE: &str = "/run/oasys/cache";
const GUEST_DATA: &str = "/run/oasys/data";
const GUEST_FILES: &str = "/run/oasys/files";
const GUEST_NETWORK: &str = "/run/oasys/network";
const GUEST_WORKSPACE: &str = "/run/oasys/workspace";
/// Where oasys-vmd mounts the tools disk.
const GUEST_NFT: &str = "/run/oasys/tools/nft";
/// Apparent size of a cache or data disk: a sparse file.
const DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Owner of the shared address of an application: no machine has this slot.
const SHARED_SLOT: u32 = 0;
pub const STOP_GRACE: Duration = Duration::from_secs(10);
pub const RETRY: Duration = Duration::from_secs(1);
/// A longer log is set aside, and replaces the previous one set aside.
pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

const fn subnet(second: u8) -> Ipv4Net {
    Ipv4Net::new_assert(Ipv4Addr::new(10, second, 0, 0), 16)
}

/// An application of an environment, at a given version of its specification.
pub struct App {
    pub namespace: String,
    pub name: String,
    pub spec: AppSpec,
    pub fingerprint: String,
    pub address: Ipv4Addr,
}

impl App {
    pub fn key(&self) -> String {
        app_key(&self.namespace, &self.name)
    }

    fn hostname(&self) -> String {
        self.name.replace('.', "-")
    }

    fn process(&self) -> proto::ProcessRef {
        proto::ProcessRef {
            vm_id: self.key(),
            process_id: APP.into(),
            container_id: APP.into(),
        }
    }
}

/// What the machines share: the VM daemon, the image store and the address plan.
pub struct Host {
    pub vmd: VmdClient,
    ipam: Ipam,
    layout: Layout,
    images: ImageStore,
    puller: Puller,
    /// Two applications of the same image must not build its file system twice.
    preparing: Mutex<()>,
    tools: OnceCell<PathBuf>,
}

/// Whether an ext4 image has a journal, read in its superblock. oasys-vmd adds one before mounting a
/// data disk.
fn has_journal(image: &Path) -> Result<bool> {
    const COMPATIBLE_FEATURES: u64 = 1024 + 0x5C;
    const HAS_JOURNAL: u8 = 0x4;
    let mut byte = [0];
    fs::File::open(image)?.read_exact_at(&mut byte, COMPATIBLE_FEATURES)?;
    Ok(byte[0] & HAS_JOURNAL != 0)
}

fn address_in(ipam: &Ipam, key: &str) -> Result<Ipv4Addr> {
    let address = ipam.allocate(key)?;
    if ipam.subnet().contains(&address) {
        return Ok(address);
    }
    ipam.release(key)?;
    Ok(ipam.allocate(key)?)
}

/// Locally administered address derived from the IP address. The next machine of an application keeps
/// both: otherwise the Mac and the other machines would go on writing to the previous one until
/// their ARP entry expires.
fn mac_address(address: Ipv4Addr) -> String {
    let [a, b, c, d] = address.octets();
    format!("02:6f:{a:02x}:{b:02x}:{c:02x}:{d:02x}")
}

/// Starts the engine's own oasys-vmd unless it already runs, and returns the subnet it serves.
///
/// macOS sometimes keeps the network of a daemon that is gone, until InternetSharing restarts. No
/// machine outlives its daemon, so nothing holds the engine to that subnet: it takes the next one.
pub fn ensure_vmd(paths: &OasysPaths, layout: &Layout) -> Result<Ipv4Net> {
    let first = layout.subnet()?.unwrap_or(SUBNETS[0]);
    if daemon_pid(&layout.daemons, VMD).is_some() && socket_ready(&layout.vmd_socket()) {
        return Ok(first);
    }
    for file in ["vmlinux", "initfs.ext4"] {
        let path = layout.guest.join(file);
        if !path.is_file() {
            bail!(
                "{} est absent : `oasys upgrade` construit les fichiers des VM",
                path.display()
            );
        }
    }
    let binary = find_binary(paths, VMD, None)?;
    let others = SUBNETS.into_iter().filter(|subnet| *subnet != first);
    let mut failure = None;
    for subnet in std::iter::once(first).chain(others) {
        // Before the start: a daemon never runs on a subnet that is not the recorded one.
        layout.write_subnet(subnet)?;
        match start_vmd(&binary, layout, subnet) {
            Ok(()) => return Ok(subnet),
            Err(error) => failure = Some(error),
        }
    }
    Err(failure
        .expect("there is at least one subnet")
        .context("aucun réseau libre pour les VM ; macOS en garde parfois jusqu'à son redémarrage"))
}

fn start_vmd(binary: &Path, layout: &Layout, subnet: Ipv4Net) -> Result<()> {
    start_daemon(
        &layout.daemons,
        VMD,
        binary,
        &[
            "--socket".into(),
            layout.vmd_socket().display().to_string(),
            "--state-dir".into(),
            layout.daemons.dir("vmd").display().to_string(),
            "--pod-subnet".into(),
            subnet.to_string(),
            "--network-name".into(),
            "oasys-native".into(),
        ],
        &layout.vmd_socket(),
    )?;
    Ok(())
}

impl Host {
    pub async fn open(layout: &Layout, store: Arc<CriStore>, subnet: Ipv4Net) -> Result<Self> {
        let vmd = VmdClient::connect(layout.vmd_socket()).await?;
        let images = ImageStore::new(layout.daemons.dir("images"), store.clone())?;
        Ok(Self {
            vmd,
            ipam: Ipam::new(subnet, store),
            layout: layout.clone(),
            puller: Puller::new(images.clone(), Some(REGISTRY.into())),
            images,
            preparing: Mutex::new(()),
            tools: OnceCell::new(),
        })
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn subnet(&self) -> Ipv4Net {
        self.ipam.subnet()
    }

    /// Address of the Mac on the machines' network.
    pub fn gateway(&self) -> Ipv4Addr {
        self.ipam.gateway()
    }

    /// Address of an application, the same as long as the subnet does not change.
    pub fn address(&self, key: &str) -> Result<Ipv4Addr> {
        address_in(&self.ipam, key)
    }

    /// Keys of the machines oasys-vmd knows.
    pub async fn machines(&self) -> Result<Vec<String>> {
        Ok(self
            .vmd
            .list_vms(HashMap::new())
            .await?
            .into_iter()
            .filter_map(|vm| vm.spec?.labels.remove(APP_LABEL))
            .collect())
    }

    async fn find(&self, key: &str) -> Result<Option<proto::VmInfo>> {
        let selector = HashMap::from([(APP_LABEL.to_string(), key.to_string())]);
        Ok(self.vmd.list_vms(selector).await?.into_iter().next())
    }

    /// Whether the application already runs at this version, left by a previous supervisor.
    pub async fn is_running(&self, app: &App) -> Result<bool> {
        Ok(self.find(&app.key()).await?.is_some_and(|vm| {
            vm.state == proto::VmState::Running as i32
                && vm.spec.is_some_and(|spec| {
                    spec.labels.get(FINGERPRINT_LABEL) == Some(&app.fingerprint)
                })
        }))
    }

    async fn image(&self, reference: &str) -> Result<ImageRecord> {
        let _guard = self.preparing.lock().await;
        let image = pull_or_cached(&self.puller, reference).await?;
        if image.os != "linux" {
            bail!("{reference} est une image {}, pas Linux", image.os);
        }
        self.images
            .ensure_rootfs(&image, &VmdBuilder(self.vmd.clone()))
            .await?;
        Ok(image)
    }

    /// Disk providing `nft`, without which a machine would start without its firewall.
    async fn tools(&self) -> Result<String> {
        let path = self
            .tools
            .get_or_try_init(|| async {
                let image = self
                    .image(&format!("{REGISTRY}/oasys/tools:latest"))
                    .await
                    .context("outils des VM : le registre local tourne-t-il ?")?;
                anyhow::Ok(self.images.rootfs_path(&image.id)?)
            })
            .await?;
        Ok(path.display().to_string())
    }

    /// Disk of the development caches. It outlives the machine: a restart does not reinstall
    /// everything. Another list of caches gets another disk.
    async fn cache_disk(&self, app: &App) -> Result<Option<String>> {
        if app.spec.caches.is_empty() {
            return Ok(None);
        }
        let names = app
            .spec
            .caches
            .iter()
            .map(|cache| cache.name.as_str())
            .collect::<Vec<_>>();
        let id = hex::encode(&Sha256::digest(names.join("\n"))[..6]);
        let directory = self.layout.app_caches(&app.namespace, &app.name);
        create_dir(&directory)?;
        let path = directory.join(format!("{id}.ext4"));
        if !path.exists() {
            for entry in fs::read_dir(&directory)? {
                fs::remove_file(entry?.path())?;
            }
            self.vmd
                .build_rootfs(proto::BuildRootfsRequest {
                    layers: Vec::new(),
                    output_path: path.display().to_string(),
                    capacity_bytes: DISK_BYTES,
                    directories: names.iter().map(|name| format!("/{name}")).collect(),
                })
                .await?;
        }
        Ok(Some(path.display().to_string()))
    }

    /// Disk of a shared service, created once and for all.
    async fn data_disk(&self, app: &App) -> Result<Option<PathBuf>> {
        if app.spec.data.is_none() {
            return Ok(None);
        }
        let path = self.layout.app_data(&app.namespace, &app.name);
        if !path.exists() {
            if let Some(parent) = path.parent() {
                create_dir(parent)?;
                // Data of every project, which the image itself does not protect.
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
            self.vmd
                .build_rootfs(proto::BuildRootfsRequest {
                    layers: Vec::new(),
                    output_path: path.display().to_string(),
                    capacity_bytes: DISK_BYTES,
                    directories: vec![format!("/{DATA_DIRECTORY}")],
                })
                .await?;
        }
        Ok(Some(path))
    }

    /// The user of the image reads the files, whoever it is; on the Mac, only their owner reaches
    /// them.
    fn write_files(&self, app: &App) -> Result<()> {
        let directory = self.layout.app_files(&app.namespace, &app.name);
        remove(fs::remove_dir_all(&directory))?;
        if app.spec.files.is_empty() {
            return Ok(());
        }
        create_dir(&directory)?;
        fs::set_permissions(
            self.layout.daemons.dir("files"),
            fs::Permissions::from_mode(0o700),
        )?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
        for (name, contents) in &app.spec.files {
            let path = directory.join(name);
            fs::write(&path, contents)
                .with_context(|| format!("écriture de {}", path.display()))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        }
        Ok(())
    }

    /// Starts the machine then the application. `step` reports what is going on.
    pub async fn boot(&self, app: &App, ruleset: &str, step: impl Fn(&str)) -> Result<()> {
        step("image en préparation");
        let image = self.image(&app.spec.image).await?;
        let args = image.config.command(&app.spec.command, &[]);
        if args.is_empty() {
            bail!("l'image {} ne déclare aucune commande", app.spec.image);
        }
        let tools = self.tools().await?;
        let cache = self.cache_disk(app).await?;
        let data = self.data_disk(app).await?;
        self.write_files(app)?;
        let key = app.key();
        let root = self
            .images
            .clone_rootfs(&image, &key, ROOT_DISK)?
            .display()
            .to_string();

        step("VM en démarrage");
        let spec = self.vm_spec(app, &image, root, cache.clone(), data.as_deref(), tools);
        self.vmd.create_vm(spec).await?;
        self.vmd.start_vm(&key).await?;
        self.mount(&key, APP, ROOT_DISK, GUEST_ROOTFS).await?;
        if cache.is_some() {
            self.mount(&key, CACHE_CONTAINER, CACHE_DISK, GUEST_CACHE)
                .await?;
        }
        if let Some(data) = &data {
            self.mount(&key, DATA_CONTAINER, DATA_DISK, GUEST_DATA)
                .await?;
            if !has_journal(data)? {
                bail!(
                    "{} n'a pas de journal : une coupure pourrait l'abîmer. oasys-vmd ou l'image \
                     oasys/tools est trop ancien, `oasys upgrade` les met à jour",
                    data.display()
                );
            }
        }
        // Before the application: it never runs without its firewall.
        self.apply_ruleset(app, ruleset).await?;
        self.vmd.spawn(self.process_spec(app, &image, args)).await?;
        Ok(())
    }

    async fn mount(&self, vm: &str, container: &str, disk: &str, target: &str) -> Result<()> {
        self.vmd
            .mount_rootfs(proto::MountRootfsRequest {
                vm_id: vm.into(),
                container_id: container.into(),
                disk_id: disk.into(),
                target: target.into(),
                tmpfs: Vec::new(),
            })
            .await?;
        Ok(())
    }

    fn vm_spec(
        &self,
        app: &App,
        image: &ImageRecord,
        root: String,
        cache: Option<String>,
        data: Option<&Path>,
        tools: String,
    ) -> proto::VmSpec {
        let disk = |id: &str, host_path: String, read_only: bool| proto::Disk {
            id: id.into(),
            host_path,
            read_only,
        };
        let share = |host_path: PathBuf, guest_path: &str| proto::Mount {
            host_path: host_path.display().to_string(),
            guest_path: guest_path.into(),
            read_only: true,
        };
        let mut mounts = vec![share(self.layout.network(&app.namespace), GUEST_NETWORK)];
        if app.spec.workspace {
            mounts.push(share(
                self.layout.workspace(&app.namespace),
                GUEST_WORKSPACE,
            ));
        }
        if !app.spec.files.is_empty() {
            mounts.push(share(
                self.layout.app_files(&app.namespace, &app.name),
                GUEST_FILES,
            ));
        }
        let gateway = self.ipam.gateway().to_string();
        proto::VmSpec {
            id: app.key(),
            cpus: app.spec.cpus,
            memory_mib: app.spec.memory_mib + pod_vm_overhead_mib(app.spec.memory_mib),
            kernel: self.layout.guest.join("vmlinux").display().to_string(),
            initfs: self.layout.guest.join("initfs.ext4").display().to_string(),
            mounts,
            nics: vec![proto::Nic {
                name: "eth0".into(),
                address_cidr: format!("{}/{}", app.address, self.ipam.subnet().prefix_len()),
                gateway: gateway.clone(),
                mac_address: mac_address(app.address),
                ..Default::default()
            }],
            labels: HashMap::from([
                (APP_LABEL.into(), app.key()),
                (FINGERPRINT_LABEL.into(), app.fingerprint.clone()),
                (
                    STOP_SIGNAL_LABEL.into(),
                    image.config.stop_signal().to_string(),
                ),
            ]),
            rosetta: image.needs_rosetta(),
            disks: [
                Some(disk(ROOT_DISK, root, false)),
                cache.map(|path| disk(CACHE_DISK, path, false)),
                data.map(|path| disk(DATA_DISK, path.display().to_string(), false)),
                Some(disk(TOOLS_DISK, tools, true)),
            ]
            .into_iter()
            .flatten()
            .collect(),
            dns_servers: vec![gateway],
            hostname: app.hostname(),
            ..Default::default()
        }
    }

    fn process_spec(
        &self,
        app: &App,
        image: &ImageRecord,
        args: Vec<String>,
    ) -> proto::ProcessSpec {
        let mount = |source: String, destination: &str, read_only: bool| proto::ProcessMount {
            source,
            destination: destination.into(),
            read_only,
            ensure_source: false,
        };
        let mut mounts = vec![mount(format!("{GUEST_NETWORK}/hosts"), "/etc/hosts", true)];
        if app.spec.workspace {
            mounts.push(mount(GUEST_WORKSPACE.into(), "/workspace", true));
        }
        if !app.spec.files.is_empty() {
            mounts.push(mount(GUEST_FILES.into(), FILES, true));
        }
        if app.spec.targets {
            let source = format!("{GUEST_NETWORK}/{TARGETS_FILE}");
            mounts.push(mount(source, TARGETS, true));
        }
        for cache in &app.spec.caches {
            let source = format!("{GUEST_CACHE}/{}", cache.name);
            mounts.push(mount(source, &cache.mount_path, false));
        }
        if let Some(target) = &app.spec.data {
            let source = format!("{GUEST_DATA}/{DATA_DIRECTORY}");
            mounts.push(mount(source, target, false));
        }
        if app.spec.job {
            // Docker sets up its networks with it, and the image has none.
            mounts.push(mount(GUEST_NFT.into(), "/usr/local/sbin/nft", true));
        }
        let user = if app.spec.root {
            proto::User::default()
        } else {
            let user = image.config.user();
            proto::User {
                uid: user.uid,
                gid: user.gid,
                username: user.name,
                ..Default::default()
            }
        };
        proto::ProcessSpec {
            vm_id: app.key(),
            process_id: APP.into(),
            container_id: APP.into(),
            args,
            env: image.config.environment(app.spec.variables()),
            cwd: image.config.working_dir.clone(),
            user: Some(user),
            rootfs_target: GUEST_ROOTFS.into(),
            mounts,
            log_path: self
                .layout
                .app_log(&app.namespace, &app.name)
                .display()
                .to_string(),
            hostname: app.hostname(),
            privileged: app.spec.job,
            ..Default::default()
        }
    }

    pub async fn apply_ruleset(&self, app: &App, ruleset: &str) -> Result<()> {
        self.vmd
            .configure_network(proto::ConfigureNetworkRequest {
                vm_id: app.key(),
                nft_ruleset: ruleset.into(),
                ..Default::default()
            })
            .await
            .context("pare-feu de la VM")
    }

    /// Waits for the application to end and returns its exit code. A lost connection to oasys-vmd is
    /// not an end: the wait resumes, and fails if the machine is gone.
    pub async fn wait(&self, app: &App) -> Result<i32> {
        loop {
            match self.vmd.wait(app.process()).await {
                Ok(event) => return Ok(event.exit_code),
                Err(error) if error.is_transport() => tokio::time::sleep(RETRY).await,
                Err(error) => return Err(error).context("VM perdue"),
            }
        }
    }

    pub async fn rotate_log(&self, app: &App) -> Result<()> {
        let path = self.layout.app_log(&app.namespace, &app.name);
        if fs::metadata(&path).is_ok_and(|log| log.len() > MAX_LOG_BYTES) {
            fs::rename(&path, path.with_extension("log.previous"))?;
            self.vmd.reopen_log(app.process()).await?;
        }
        Ok(())
    }

    /// Asks the application to end, then deletes its machine and its root disk.
    async fn stop(&self, key: &str) -> Result<()> {
        if let Some(vm) = self.find(key).await?
            && vm.state == proto::VmState::Running as i32
        {
            let signal = vm
                .spec
                .and_then(|spec| spec.labels.get(STOP_SIGNAL_LABEL)?.parse().ok())
                .unwrap_or(libc::SIGTERM);
            let process = proto::ProcessRef {
                vm_id: key.into(),
                process_id: APP.into(),
                container_id: APP.into(),
            };
            let request = proto::SignalRequest {
                vm_id: key.into(),
                process_id: APP.into(),
                container_id: APP.into(),
                signal,
            };
            // The application may be over, or not started yet: only the deletion below matters.
            if self.vmd.signal(request).await.is_ok() {
                let _ = tokio::time::timeout(STOP_GRACE, self.vmd.wait(process)).await;
            }
        }
        self.vmd.delete_vm(key).await?;
        self.images.remove_sandbox(key)?;
        Ok(())
    }

    /// `stop` for as long as it takes: a machine left behind would keep its address.
    pub async fn stop_surely(&self, key: &str) {
        while let Err(error) = self.stop(key).await {
            let lost = error
                .downcast_ref::<VmdError>()
                .is_some_and(VmdError::is_transport);
            if !lost {
                eprintln!("{key} : arrêt impossible, nouvel essai : {error:#}");
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// Keeps the log of a machine that failed as the log of its runner.
    pub fn keep_log(&self, namespace: &str, job: &str, runner: &str) -> Result<()> {
        let log = self.layout.app_log(namespace, job);
        let kept = self.layout.app_log(namespace, runner);
        if log.is_file()
            && let Some(directory) = kept.parent()
        {
            create_dir(directory)?;
            fs::rename(&log, &kept)?;
        }
        Ok(())
    }

    /// Address of an application that several machines run, or take over from each other.
    pub fn shared_address(&self, namespace: &str, app: &str) -> Result<Ipv4Addr> {
        self.address(&app_key(namespace, &machine_name(app, SHARED_SLOT)))
    }

    /// Drops what a removed machine leaves: addresses, caches and logs.
    pub fn forget(&self, namespace: &str, app: &str) -> Result<()> {
        self.ipam.release(&app_key(namespace, app))?;
        if let (app, 1) = application(app) {
            let shared = machine_name(app, SHARED_SLOT);
            self.ipam.release(&app_key(namespace, &shared))?;
        }
        remove(fs::remove_dir_all(self.layout.app_caches(namespace, app)))?;
        remove(fs::remove_dir_all(self.layout.app_logs(namespace, app)))?;
        remove(fs::remove_dir_all(self.layout.app_files(namespace, app)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_follow_the_subnet() {
        let home = tempfile::tempdir().unwrap();
        let store = Arc::new(CriStore::open(&home.path().join("state.lilia")).unwrap());
        let before = Ipam::new(SUBNETS[0], store.clone());
        let old = before.allocate("demo-dev.api").unwrap();
        let after = Ipam::new(SUBNETS[1], store);
        assert_eq!(
            address_in(&after, "demo-dev.api").unwrap(),
            Ipv4Addr::new(10, 246, 0, 2)
        );
        assert_ne!(address_in(&after, "demo-dev.api").unwrap(), old);
    }

    #[test]
    fn an_address_always_has_the_same_unicast_mac() {
        assert_eq!(
            mac_address(Ipv4Addr::new(10, 245, 0, 2)),
            "02:6f:0a:f5:00:02"
        );
    }
}
