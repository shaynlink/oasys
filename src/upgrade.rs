//! `oasys upgrade` : installe une version d'oasys compilée depuis git, à côté des précédentes.
//!
//! - Sources : `~/.oasys/src/oasys` (dépôt SHA-256) et `~/.oasys/src/liliadb`, au commit de
//!   `lilia.ref` (dépendances `path = "../liliadb/…"`).
//! - Versions : `~/.oasys/releases/<commit>/bin`. `~/.oasys/bin` contient une copie (clone APFS)
//!   de la courante, chaque fichier étant remplacé atomiquement : macOS enregistre
//!   l'autorisation « Réseau local » par chemin réel, un lien vers la version la perdrait à
//!   chaque mise à jour. `releases/current` et `releases/previous` désignent la version
//!   installée et celle de `--rollback`.
//! - Artefacts invités (noyau, initfs, images tools/cp-vm/node-vm) reconstruits seulement si
//!   leurs sources ont changé (`~/.oasys/cri/guest/versions.json`).
//! - Services du Mac (`~/.oasys/services`) compilés de la même façon, si leur script a changé.
//! - Signature : ad hoc par défaut. Avec `--codesign-identity` (mémorisée dans
//!   `~/.oasys/codesign-identity`), les binaires Rust sont signés par cette identité : macOS
//!   reconnaît alors le même programme d'une version à l'autre (une signature ad hoc change à
//!   chaque compilation, et chaque version redemande l'autorisation). oasys-vmd reste ad hoc :
//!   InternetSharing refuse `vmnet_network_create` à un processus dont la chaîne de signature
//!   n'est pas approuvée (« audit token not properly signed »), cas d'un certificat auto-signé.
//! - Ensuite : agents launchd rechargés. S'il y a un cluster, il redémarre sur les nouveaux
//!   binaires, ce qui relance tous les pods, puis ses modules plateforme sont réappliqués
//!   (`oasys platform upgrade`).

use crate::service::{self, Agent};
use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_REPOSITORY: &str = "https://github.com/shaynlink/oasys.git";
const LILIA_REPOSITORY: &str = "https://github.com/shaynlink/lilia.git";
/// Binaires Rust d'une version (oasys-vmd vient de Swift).
const CARGO_BINARIES: [&str; 4] = ["oasys", "oasys-cri", "oasys-csi", "oasys-guest-agent"];
/// Services du Mac, compilés par `services/<nom>/build.sh`.
const SERVICES: [&str; 5] = ["perses", "pocket-id", "postgres", "prometheus", "valkey"];
/// Versions conservées en plus de la courante et de la précédente.
const KEPT_RELEASES: usize = 3;

#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    /// URL ou chemin du dépôt oasys.
    pub repository: String,
    /// Tag, branche ou commit.
    pub reference: String,
    /// Ne reconstruit pas les artefacts invités.
    pub skip_guest: bool,
    /// Identité de signature du trousseau, mémorisée pour les mises à jour suivantes.
    pub codesign_identity: Option<String>,
}

struct Layout {
    source: PathBuf,
    lilia: PathBuf,
    releases: PathBuf,
    bin: PathBuf,
    guest_versions: PathBuf,
    codesign_identity: PathBuf,
}

impl Layout {
    fn new(paths: &OasysPaths) -> Self {
        Self {
            source: paths.root.join("src/oasys"),
            lilia: paths.root.join("src/liliadb"),
            releases: paths.root.join("releases"),
            bin: paths.root.join("bin"),
            guest_versions: paths.root.join("cri/guest/versions.json"),
            codesign_identity: paths.root.join("codesign-identity"),
        }
    }

    fn release(&self, id: &str) -> PathBuf {
        self.releases.join(id)
    }

    fn current_file(&self) -> PathBuf {
        self.releases.join("current")
    }

    fn previous_file(&self) -> PathBuf {
        self.releases.join("previous")
    }
}

/// Exécute une commande en affichant sa sortie ; échoue si elle échoue.
fn run(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("lancement de {command:?}"))?;
    if !status.success() {
        bail!("{command:?} : {status}");
    }
    Ok(())
}

/// Sortie standard d'une commande, `None` si elle échoue.
fn capture(command: &mut Command) -> Result<Option<String>> {
    let output = command
        .output()
        .with_context(|| format!("lancement de {command:?}"))?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string()))
}

fn git(dir: &Path) -> Command {
    let mut command = Command::new("git");
    command.arg("-C").arg(dir);
    command
}

/// Dépôt `dir` pointant sur `url`, créé au format d'objets donné s'il n'existe pas.
fn ensure_repository(dir: &Path, url: &str, object_format: &str) -> Result<()> {
    if !dir.join(".git").is_dir() {
        std::fs::create_dir_all(dir)?;
        run(Command::new("git")
            .args(["init", "-q", &format!("--object-format={object_format}")])
            .arg(dir))?;
        run(git(dir).args(["remote", "add", "origin", url]))?;
    } else {
        run(git(dir).args(["remote", "set-url", "origin", url]))?;
    }
    Ok(())
}

/// Commit désigné par `reference` : tag, branche distante, puis commit.
fn resolve(source: &Path, reference: &str) -> Result<String> {
    let candidates = [
        format!("refs/tags/{reference}"),
        format!("refs/remotes/origin/{reference}"),
        reference.to_string(),
    ];
    for candidate in candidates {
        if let Some(commit) = capture(git(source).args([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{candidate}^{{commit}}"),
        ]))? {
            return Ok(commit);
        }
    }
    bail!("référence {reference} introuvable dans le dépôt")
}

fn checkout_source(layout: &Layout, options: &UpgradeOptions) -> Result<String> {
    ensure_repository(&layout.source, &options.repository, "sha256")?;
    run(git(&layout.source).args([
        "fetch",
        "-q",
        "--tags",
        "--force",
        "origin",
        "+refs/heads/*:refs/remotes/origin/*",
    ]))?;
    let commit = resolve(&layout.source, &options.reference)?;
    run(git(&layout.source).args(["checkout", "-q", "--force", "--detach", &commit]))?;
    // Les fichiers ignorés (target/, .build/) restent : compilation incrémentale.
    run(git(&layout.source).args(["clean", "-q", "-fd"]))?;

    let lilia_ref = std::fs::read_to_string(layout.source.join("lilia.ref"))
        .context("lilia.ref absent de cette version")?
        .trim()
        .to_string();
    ensure_repository(&layout.lilia, LILIA_REPOSITORY, "sha1")?;
    let current = capture(git(&layout.lilia).args(["rev-parse", "HEAD"]))?;
    if current.as_deref() != Some(lilia_ref.as_str()) {
        run(git(&layout.lilia).args(["fetch", "-q", "--depth", "1", "origin", &lilia_ref]))?;
        run(git(&layout.lilia).args(["checkout", "-q", "--force", "--detach", "FETCH_HEAD"]))?;
    }
    Ok(commit)
}

/// Version : commit abrégé, suivi de l'empreinte de l'identité de signature s'il y en a une
/// (changer d'identité produit une nouvelle version, rechargée comme une mise à jour).
fn release_id(commit: &str, identity: Option<&str>) -> String {
    let short = &commit[..commit.len().min(12)];
    match identity {
        Some(identity) => {
            let digest = hex::encode(sha2::Sha256::digest(identity.as_bytes()));
            format!("{short}-{}", &digest[..8])
        }
        None => short.to_string(),
    }
}

/// Identité donnée, sinon celle mémorisée par une mise à jour précédente.
fn codesign_identity(layout: &Layout, requested: Option<&str>) -> Result<Option<String>> {
    if let Some(identity) = requested {
        let identity = identity.trim();
        if identity.is_empty() {
            bail!("--codesign-identity vide");
        }
        return Ok(Some(identity.to_string()));
    }
    match std::fs::read_to_string(&layout.codesign_identity) {
        Ok(stored) => Ok(Some(stored.trim().to_string()).filter(|s| !s.is_empty())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// L'identité existe dans le trousseau (certificat et clé de signature de code). Un certificat
/// auto-signé non approuvé convient : seule la stabilité de l'identité compte.
fn check_signing_identity(identity: &str) -> Result<()> {
    let listing = capture(Command::new("security").args(["find-identity", "-p", "codesigning"]))?
        .unwrap_or_default();
    if !listing.contains(&format!("\"{identity}\"")) {
        bail!(
            "identité de signature « {identity} » introuvable dans le trousseau : la créer \
             (Trousseau d'accès → Assistant de certification → Créer un certificat…, type \
             « Signature de code », voir RUNBOOK) ou supprimer ~/.oasys/codesign-identity pour \
             revenir à la signature ad hoc"
        );
    }
    Ok(())
}

fn release_complete(bin: &Path) -> bool {
    CARGO_BINARIES
        .iter()
        .chain(["oasys-vmd"].iter())
        .all(|name| bin.join(name).is_file())
}

fn build_release(layout: &Layout, id: &str, identity: Option<&str>) -> Result<PathBuf> {
    let release = layout.release(id);
    if release_complete(&release.join("bin")) {
        println!("✔ version {id} déjà compilée");
        return Ok(release);
    }
    // Restes de compilations interrompues, quelle que soit leur version.
    for entry in std::fs::read_dir(&layout.releases)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "partial") {
            std::fs::remove_dir_all(&path)?;
        }
    }
    let partial = layout.releases.join(format!("{id}.partial"));
    let bin = partial.join("bin");
    std::fs::create_dir_all(&bin)?;
    let mut cargo = Command::new("cargo");
    cargo
        .current_dir(&layout.source)
        .args(["build", "--release", "--locked"]);
    for package in CARGO_BINARIES {
        cargo.args(["-p", package]);
    }
    run(&mut cargo)?;
    for name in CARGO_BINARIES {
        std::fs::copy(
            layout.source.join("target/release").join(name),
            bin.join(name),
        )
        .with_context(|| format!("copie de {name}"))?;
        if let Some(identity) = identity {
            run(Command::new("codesign")
                .args(["--force", "--sign", identity, "--identifier"])
                .arg(format!("dev.oasys.{name}"))
                .arg(bin.join(name)))?;
        }
    }
    // Ad hoc (défaut de build.sh) quelle que soit l'identité : voir l'en-tête du module.
    run(Command::new(layout.source.join("swift/oasys-vmd/build.sh")).env("OASYS_BIN_DIR", &bin))?;
    if release.exists() {
        std::fs::remove_dir_all(&release)?;
    }
    std::fs::rename(&partial, &release)?;
    println!("✔ version {id} compilée");
    Ok(release)
}

/// Empreintes des sources de chaque artefact invité, lues dans git pour `commit`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestVersions {
    pub kernel: Option<String>,
    pub initfs: Option<String>,
    pub images: Option<String>,
    /// Services du Mac, par nom.
    #[serde(default)]
    pub services: BTreeMap<String, String>,
}

fn object(source: &Path, commit: &str, path: &str) -> Result<String> {
    capture(git(source).args(["rev-parse", &format!("{commit}:{path}")]))?
        .with_context(|| format!("{path} absent du commit {commit}"))
}

fn guest_versions(source: &Path, commit: &str) -> Result<GuestVersions> {
    // Le noyau et l'initfs sont construits avec la chaîne de Containerization épinglée par
    // Package.resolved.
    let containerization = object(source, commit, "swift/oasys-vmd/Package.resolved")?;
    let kernel = object(source, commit, "guest/kernel")?;
    let images = [
        "guest/tools",
        "guest/cp-vm",
        "guest/node-vm",
        "guest/build-images.sh",
    ]
    .iter()
    .map(|path| object(source, commit, path))
    .collect::<Result<Vec<_>>>()?
    .join("+");
    let services = SERVICES
        .iter()
        .map(|service| {
            let object = object(source, commit, &format!("services/{service}"))?;
            Ok((service.to_string(), object))
        })
        .collect::<Result<_>>()?;
    Ok(GuestVersions {
        kernel: Some(format!("{kernel}+{containerization}")),
        initfs: Some(containerization),
        images: Some(images),
        services,
    })
}

fn read_guest_versions(path: &Path) -> Result<Option<GuestVersions>> {
    match std::fs::read_to_string(path) {
        Ok(raw) => Ok(Some(serde_json::from_str(&raw)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_guest_versions(path: &Path, versions: &GuestVersions) -> Result<()> {
    crate::state::write_file_ensuring_parent(path, &serde_json::to_string_pretty(versions)?)
}

/// Artefacts à reconstruire. Sans `versions.json` (construits à la main), le noyau et l'initfs
/// présents sont adoptés ; les images, rapides à refaire, sont reconstruites.
pub fn guest_plan(
    installed: Option<&GuestVersions>,
    wanted: &GuestVersions,
    kernel_present: bool,
    initfs_present: bool,
) -> (bool, bool, bool) {
    match installed {
        Some(installed) => (
            !kernel_present || installed.kernel != wanted.kernel,
            !initfs_present || installed.initfs != wanted.initfs,
            installed.images != wanted.images,
        ),
        None => (!kernel_present, !initfs_present, true),
    }
}

fn build_guest(paths: &OasysPaths, layout: &Layout, commit: &str) -> Result<()> {
    let wanted = guest_versions(&layout.source, commit)?;
    let installed = read_guest_versions(&layout.guest_versions)?;
    let guest_dir = paths.root.join("cri/guest");
    let (kernel, initfs, images) = guest_plan(
        installed.as_ref(),
        &wanted,
        guest_dir.join("vmlinux").is_file(),
        guest_dir.join("initfs.ext4").is_file(),
    );
    let mut current = installed.unwrap_or_default();
    // Le noyau et l'initfs partent du checkout SwiftPM de Containerization.
    if kernel || initfs {
        run(Command::new("swift")
            .args(["package", "resolve", "--package-path"])
            .arg(layout.source.join("swift/oasys-vmd")))?;
    }
    if kernel {
        println!("noyau invité : reconstruction (~10 min)");
        run(&mut Command::new(
            layout.source.join("guest/kernel/build.sh"),
        ))?;
    }
    current.kernel = wanted.kernel.clone();
    write_guest_versions(&layout.guest_versions, &current)?;
    for (service, wanted) in &wanted.services {
        let installed = paths.root.join("services").join(service).is_dir();
        if installed && current.services.get(service) == Some(wanted) {
            continue;
        }
        println!("service {service} : compilation (quelques minutes au plus)");
        let script = format!("services/{service}/build.sh");
        run(&mut Command::new(layout.source.join(script)))?;
        current.services.insert(service.clone(), wanted.clone());
        write_guest_versions(&layout.guest_versions, &current)?;
    }
    if initfs {
        println!("initfs : reconstruction");
        run(&mut Command::new(
            layout.source.join("guest/initfs/build.sh"),
        ))?;
    }
    current.initfs = wanted.initfs.clone();
    write_guest_versions(&layout.guest_versions, &current)?;
    if images && !registry_reachable() {
        println!(
            "images invitées : registre 127.0.0.1:5050 absent, construites par `oasys service install`"
        );
        return Ok(());
    }
    if images {
        build_images(layout)?;
    }
    current.images = wanted.images;
    write_guest_versions(&layout.guest_versions, &current)?;
    Ok(())
}

fn registry_reachable() -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], crate::platform_shared::REGISTRY_PORT)),
        std::time::Duration::from_secs(1),
    )
    .is_ok()
}

fn build_images(layout: &Layout) -> Result<()> {
    println!("images invitées : reconstruction (tools, cp-vm, node-vm)");
    run(&mut Command::new(
        layout.source.join("guest/build-images.sh"),
    ))
}

/// Images invitées de la version installée encore à construire (premier `oasys service install`,
/// le registre n'existait pas pendant `oasys upgrade`).
pub fn build_pending_images(paths: &OasysPaths) -> Result<()> {
    let layout = Layout::new(paths);
    let Some(commit) = capture(git(&layout.source).args(["rev-parse", "HEAD"]))? else {
        return Ok(());
    };
    let wanted = guest_versions(&layout.source, &commit)?;
    let mut current = read_guest_versions(&layout.guest_versions)?.unwrap_or_default();
    if current.images == wanted.images {
        return Ok(());
    }
    build_images(&layout)?;
    current.images = wanted.images;
    write_guest_versions(&layout.guest_versions, &current)
}

/// Version installée dans `~/.oasys/bin` : `releases/current`, ou la cible du lien laissé par
/// une version d'oasys antérieure à ce fichier.
fn current_release(layout: &Layout) -> Option<String> {
    if let Ok(target) = std::fs::read_link(&layout.bin) {
        let release = target.parent()?.file_name()?;
        return Some(release.to_string_lossy().into_owned());
    }
    let id = std::fs::read_to_string(layout.current_file()).ok()?;
    Some(id.trim().to_string()).filter(|id| !id.is_empty())
}

/// Installe `release/bin` dans `~/.oasys/bin`, fichier par fichier (copie puis renommage
/// atomique) : les chemins ne changent pas et les processus en cours gardent leur binaire. Un
/// `~/.oasys/bin` d'installation manuelle est d'abord rangé en version `manual`.
fn switch_to(layout: &Layout, id: &str) -> Result<()> {
    if layout.bin.is_symlink() {
        std::fs::remove_file(&layout.bin)?;
    } else if layout.bin.is_dir() && current_release(layout).is_none() {
        let manual = layout.release("manual");
        if manual.exists() {
            std::fs::remove_dir_all(&manual)?;
        }
        std::fs::create_dir_all(&manual)?;
        std::fs::rename(&layout.bin, manual.join("bin"))?;
        std::fs::write(layout.previous_file(), "manual")?;
    }
    std::fs::create_dir_all(&layout.bin)?;
    for entry in std::fs::read_dir(layout.release(id).join("bin"))? {
        let entry = entry?;
        let name = entry.file_name();
        let staging = layout.bin.join(format!(".{}.next", name.to_string_lossy()));
        std::fs::copy(entry.path(), &staging)
            .with_context(|| format!("copie de {}", entry.path().display()))?;
        std::fs::rename(&staging, layout.bin.join(&name))?;
    }
    std::fs::write(layout.current_file(), id)?;
    Ok(())
}

/// Recharge les agents installés sur les nouveaux binaires, puis réapplique la plateforme du
/// cluster s'il y en a un.
fn apply(paths: &OasysPaths, layout: &Layout) -> Result<()> {
    if !service::installed(Agent::Registry) {
        println!("agents launchd non installés : `oasys service install` pour les activer");
        return Ok(());
    }
    let oasys = layout.bin.join("oasys");
    run(Command::new(&oasys).args(["service", "reload"]))?;
    if !service::installed(Agent::Cluster) {
        return Ok(());
    }
    println!("modules plateforme : réapplication (attend le cluster)");
    let ready = crate::cri_cluster::wait_ready(paths, std::time::Duration::from_secs(600));
    // Les modules sont ceux du cluster oasys cri, pas ceux du contexte kubectl courant.
    let kubeconfig = crate::cri_infra::CriLayout::new(paths).kubeconfig();
    match ready {
        Ok(()) => run(Command::new(&oasys)
            .args(["platform", "upgrade"])
            .env("KUBECONFIG", kubeconfig)),
        Err(error) => {
            eprintln!("cluster pas prêt ({error:#}) : relancer `oasys platform upgrade` plus tard");
            Ok(())
        }
    }
}

/// Garde la courante, la précédente et les `KEPT_RELEASES` plus récentes.
fn prune(layout: &Layout, current: &str, previous: Option<&str>) -> Result<()> {
    let mut releases = std::fs::read_dir(&layout.releases)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let path = entry.path();
            path.join("bin").is_dir() && path.extension().is_none_or(|ext| ext != "partial")
        })
        .filter_map(|entry| {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some((modified, entry.file_name().to_string_lossy().into_owned()))
        })
        .filter(|(_, id)| id != current && Some(id.as_str()) != previous)
        .collect::<Vec<_>>();
    releases.sort();
    let excess = releases.len().saturating_sub(KEPT_RELEASES);
    for (_, id) in releases.into_iter().take(excess) {
        std::fs::remove_dir_all(layout.release(&id))?;
        println!("version {id} supprimée");
    }
    Ok(())
}

pub fn upgrade(paths: &OasysPaths, options: &UpgradeOptions) -> Result<()> {
    let layout = Layout::new(paths);
    std::fs::create_dir_all(&layout.releases)?;
    let commit = checkout_source(&layout, options)?;
    let identity = codesign_identity(&layout, options.codesign_identity.as_deref())?;
    if let Some(identity) = &identity {
        check_signing_identity(identity)?;
        std::fs::write(&layout.codesign_identity, identity)?;
    }
    let id = release_id(&commit, identity.as_deref());
    println!("version cible : {id} ({})", options.reference);
    build_release(&layout, &id, identity.as_deref())?;
    if !options.skip_guest {
        build_guest(paths, &layout, &commit)?;
    }
    let previous = current_release(&layout);
    if previous.as_deref() == Some(id.as_str()) {
        println!("✔ {id} est déjà la version courante");
    } else {
        switch_to(&layout, &id)?;
        if let Some(previous) = &previous {
            std::fs::write(layout.previous_file(), previous)?;
        }
        println!("✔ ~/.oasys/bin : version {id}");
    }
    apply(paths, &layout)?;
    let previous = std::fs::read_to_string(layout.previous_file()).ok();
    prune(&layout, &id, previous.as_deref().map(str::trim))?;
    Ok(())
}

pub fn rollback(paths: &OasysPaths) -> Result<()> {
    let layout = Layout::new(paths);
    let previous = std::fs::read_to_string(layout.previous_file())
        .context("aucune version précédente enregistrée")?
        .trim()
        .to_string();
    if !release_complete(&layout.release(&previous).join("bin")) {
        bail!("version précédente {previous} incomplète ou supprimée");
    }
    let current = current_release(&layout);
    switch_to(&layout, &previous)?;
    if let Some(current) = current {
        std::fs::write(layout.previous_file(), current)?;
    }
    println!("✔ ~/.oasys/bin : version {previous}");
    apply(paths, &layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn versions(kernel: &str, initfs: &str, images: &str) -> GuestVersions {
        GuestVersions {
            kernel: Some(kernel.into()),
            initfs: Some(initfs.into()),
            images: Some(images.into()),
            services: BTreeMap::new(),
        }
    }

    #[test]
    fn signing_identity_is_read_back_and_part_of_the_release_id() {
        let root = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: root.path().to_path_buf(),
        };
        let layout = Layout::new(&paths);
        assert_eq!(codesign_identity(&layout, None).unwrap(), None);
        assert_eq!(release_id("0123456789abcdef", None), "0123456789ab");
        let identity = codesign_identity(&layout, Some(" oasys local ")).unwrap();
        assert_eq!(identity.as_deref(), Some("oasys local"));
        assert_eq!(codesign_identity(&layout, None).unwrap(), None);
        std::fs::write(&layout.codesign_identity, "oasys local\n").unwrap();
        assert_eq!(
            codesign_identity(&layout, None).unwrap().as_deref(),
            Some("oasys local")
        );
        let signed = release_id("0123456789abcdef", identity.as_deref());
        assert!(check_signing_identity("oasys identité inexistante").is_err());
        assert!(signed.starts_with("0123456789ab-") && signed.len() == 21);
        assert_ne!(signed, release_id("0123456789abcdef", Some("autre")));
        assert!(codesign_identity(&layout, Some("  ")).is_err());
    }

    #[test]
    fn only_changed_guest_artifacts_are_rebuilt() {
        let wanted = versions("k2", "i1", "m1");
        assert_eq!(
            guest_plan(Some(&versions("k1", "i1", "m1")), &wanted, true, true),
            (true, false, false)
        );
        assert_eq!(
            guest_plan(Some(&wanted), &wanted, true, false),
            (false, true, false)
        );
        assert_eq!(guest_plan(None, &wanted, true, true), (false, false, true));
        assert_eq!(guest_plan(None, &wanted, false, true), (true, false, true));
    }

    #[test]
    fn switching_moves_a_manual_install_aside_and_keeps_a_rollback_target() {
        let root = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: root.path().to_path_buf(),
        };
        let layout = Layout::new(&paths);
        std::fs::create_dir_all(layout.bin.clone()).unwrap();
        std::fs::write(layout.bin.join("oasys-vmd"), "manuel").unwrap();
        for id in ["aaa", "bbb"] {
            std::fs::create_dir_all(layout.release(id).join("bin")).unwrap();
            std::fs::write(layout.release(id).join("bin/oasys"), id).unwrap();
        }
        switch_to(&layout, "aaa").unwrap();
        assert_eq!(current_release(&layout).as_deref(), Some("aaa"));
        assert_eq!(
            std::fs::read_to_string(layout.release("manual").join("bin/oasys-vmd")).unwrap(),
            "manuel"
        );
        assert_eq!(
            std::fs::read_to_string(layout.previous_file()).unwrap(),
            "manual"
        );
        switch_to(&layout, "bbb").unwrap();
        assert_eq!(current_release(&layout).as_deref(), Some("bbb"));
        assert_eq!(
            std::fs::read_to_string(layout.previous_file()).unwrap(),
            "manual"
        );
    }

    #[test]
    fn binaries_keep_their_real_path_across_releases() {
        let root = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: root.path().canonicalize().unwrap(),
        };
        let layout = Layout::new(&paths);
        for id in ["aaa", "bbb"] {
            std::fs::create_dir_all(layout.release(id).join("bin")).unwrap();
            std::fs::write(layout.release(id).join("bin/oasys"), id).unwrap();
        }
        // Lien laissé par une version antérieure.
        std::os::unix::fs::symlink(layout.release("aaa").join("bin"), &layout.bin).unwrap();
        assert_eq!(current_release(&layout).as_deref(), Some("aaa"));
        for id in ["bbb", "aaa"] {
            switch_to(&layout, id).unwrap();
            let oasys = layout.bin.join("oasys");
            assert_eq!(oasys.canonicalize().unwrap(), oasys);
            assert_eq!(std::fs::read_to_string(&oasys).unwrap(), id);
            assert_eq!(current_release(&layout).as_deref(), Some(id));
        }
        // La version d'origine n'est pas modifiée par l'installation de la suivante.
        assert_eq!(
            std::fs::read_to_string(layout.release("bbb").join("bin/oasys")).unwrap(),
            "bbb"
        );
        assert!(!layout.release("manual").exists());
    }

    #[test]
    fn pruning_keeps_current_previous_and_recent_releases() {
        let root = tempfile::tempdir().unwrap();
        let paths = OasysPaths {
            root: root.path().to_path_buf(),
        };
        let layout = Layout::new(&paths);
        for id in ["r1", "r2", "r3", "r4", "r5", "r6"] {
            std::fs::create_dir_all(layout.release(id).join("bin")).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        prune(&layout, "r6", Some("r1")).unwrap();
        let mut left = std::fs::read_dir(&layout.releases)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        left.sort();
        assert_eq!(left, ["r1", "r3", "r4", "r5", "r6"]);
    }
}
