//! `oasys vm image build windows` : image dorée Windows 11 ARM pour les pods `oasys-windows`
//! (ADR-012). Installation sans surveillance et sans écran sous QEMU + Hypervisor.framework,
//! puis publication au format OCI de Tart (disque brut + variables UEFI).
//!
//! `oasys vm image build macos` : variante « oasys-ready » d'une image macOS au format Tart
//! (ADR-010). L'agent est installé en LaunchDaemon directement sur le volume Data de l'image,
//! monté sur l'hôte : ni démarrage de la VM, ni SSH, ni identifiants par défaut.
//!
//! L'ISO Windows et l'ISO des pilotes virtio-win sont fournies par l'utilisateur (licences).
//! `oasys-guest-agent.exe` est compilé par l'utilisateur (`cargo xwin build --target
//! aarch64-pc-windows-msvc`, qui télécharge le CRT et le SDK Microsoft sous leur licence).

use crate::state::OasysPaths;
use anyhow::{Context, Result, bail};
use oasys_image::vm_image::VmConfigJson;
use oasys_image::{
    DarwinImagePush, ImageReference, RegistryAuth, VmImagePush, push_darwin_image, push_vm_image,
};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Taille du magasin de variables UEFI (pflash) attendue par EDK2 sur la machine `virt`.
const UEFI_VARS_BYTES: u64 = 64 * 1024 * 1024;
/// Durée maximale de l'installation (copie, redémarrages, OOBE, SetupComplete).
const INSTALL_TIMEOUT: Duration = Duration::from_secs(3 * 3600);
/// Fenêtre pendant laquelle une touche est envoyée (« Press any key to boot from CD »).
const BOOT_KEY_WINDOW: Duration = Duration::from_secs(40);
/// Port de l'agent invité (mTLS), voir `oasys_guest_agent::TCP_PORT`.
const AGENT_PORT: u16 = 7447;
const VOLUME_NAME: &str = "OASYSWIN";

#[derive(Debug, Clone)]
pub struct WindowsBuildOptions {
    pub iso: PathBuf,
    pub drivers: PathBuf,
    pub agent: Option<PathBuf>,
    pub tag: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub edition: String,
    pub product_key: Option<String>,
}

/// Outils QEMU de l'hôte (Homebrew) : mêmes règles que `QemuInstall.locate` d'oasys-vmd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuTools {
    pub binary: PathBuf,
    pub firmware: PathBuf,
    pub swtpm: Option<PathBuf>,
}

fn search_path() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in ["/opt/homebrew/bin", "/usr/local/bin"] {
        if !dirs.iter().any(|d| d == Path::new(extra)) {
            dirs.push(extra.into());
        }
    }
    dirs
}

fn find(binary: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(binary)).find(|p| p.is_file())
}

/// `qemu-system-aarch64`, son firmware EDK2 (`<préfixe>/share/qemu/edk2-aarch64-code.fd`) et
/// `swtpm` s'il est installé.
pub fn locate_qemu_in(dirs: &[PathBuf]) -> Option<QemuTools> {
    let binary = find("qemu-system-aarch64", dirs)?;
    let resolved = std::fs::canonicalize(&binary).unwrap_or_else(|_| binary.clone());
    let prefix = resolved.parent()?.parent()?;
    let firmware = prefix.join("share/qemu/edk2-aarch64-code.fd");
    firmware.is_file().then(|| QemuTools {
        binary,
        firmware,
        swtpm: find("swtpm", dirs),
    })
}

pub fn locate_qemu() -> Option<QemuTools> {
    locate_qemu_in(&search_path())
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn component(name: &str, body: &str) -> String {
    format!(
        "    <component name=\"{name}\" processorArchitecture=\"arm64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\n{body}    </component>\n"
    )
}

fn run_synchronous(commands: &[&str]) -> String {
    let mut out = String::from("      <RunSynchronous>\n");
    for (index, command) in commands.iter().enumerate() {
        out.push_str(&format!(
            "        <RunSynchronousCommand wcm:action=\"add\"><Order>{}</Order><Path>{}</Path></RunSynchronousCommand>\n",
            index + 1,
            xml_escape(command)
        ));
    }
    out.push_str("      </RunSynchronous>\n");
    out
}

/// `autounattend.xml` : disque 0 effacé (EFI, MSR, NTFS), édition choisie, contrôles TPM /
/// Secure Boot / RAM levés, OOBE sans compte en ligne, compte local administrateur jetable.
pub fn autounattend_xml(edition: &str, product_key: Option<&str>, password: &str) -> String {
    let product_key = match product_key {
        Some(key) => format!(
            "        <ProductKey><Key>{}</Key><WillShowUI>OnError</WillShowUI></ProductKey>\n",
            xml_escape(key)
        ),
        None => "        <ProductKey><WillShowUI>Never</WillShowUI></ProductKey>\n".into(),
    };
    let copy_setup = "cmd /c for %d in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do @if exist %d:\\oasys\\setup.ps1 (xcopy /e /i /y %d:\\oasys C:\\Oasys\\setup && mkdir C:\\Windows\\Setup\\Scripts & copy /y %d:\\oasys\\SetupComplete.cmd C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd)";
    let windows_pe = component(
        "Microsoft-Windows-International-Core-WinPE",
        "      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>\n      <InputLocale>en-US</InputLocale>\n      <SystemLocale>en-US</SystemLocale>\n      <UILanguage>en-US</UILanguage>\n      <UserLocale>en-US</UserLocale>\n",
    ) + &component(
        "Microsoft-Windows-Setup",
        &format!(
            "{}      <DiskConfiguration>\n        <Disk wcm:action=\"add\">\n          <DiskID>0</DiskID>\n          <WillWipeDisk>true</WillWipeDisk>\n          <CreatePartitions>\n            <CreatePartition wcm:action=\"add\"><Order>1</Order><Type>EFI</Type><Size>100</Size></CreatePartition>\n            <CreatePartition wcm:action=\"add\"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>\n            <CreatePartition wcm:action=\"add\"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>\n          </CreatePartitions>\n          <ModifyPartitions>\n            <ModifyPartition wcm:action=\"add\"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>\n            <ModifyPartition wcm:action=\"add\"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>\n            <ModifyPartition wcm:action=\"add\"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>\n          </ModifyPartitions>\n        </Disk>\n      </DiskConfiguration>\n      <ImageInstall>\n        <OSImage>\n          <InstallFrom><MetaData wcm:action=\"add\"><Key>/IMAGE/NAME</Key><Value>{}</Value></MetaData></InstallFrom>\n          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>\n        </OSImage>\n      </ImageInstall>\n      <UserData>\n        <AcceptEula>true</AcceptEula>\n{product_key}      </UserData>\n",
            run_synchronous(&[
                "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f",
                "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f",
                "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f",
            ]),
            xml_escape(edition)
        ),
    );
    let specialize = component(
        "Microsoft-Windows-Deployment",
        &run_synchronous(&[copy_setup]),
    ) + &component(
        "Microsoft-Windows-Shell-Setup",
        "      <ComputerName>oasys-win</ComputerName>\n      <TimeZone>UTC</TimeZone>\n",
    );
    let oobe = component(
        "Microsoft-Windows-Shell-Setup",
        &format!(
            "      <OOBE>\n        <HideEULAPage>true</HideEULAPage>\n        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\n        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\n        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\n        <ProtectYourPC>3</ProtectYourPC>\n      </OOBE>\n      <UserAccounts>\n        <LocalAccounts>\n          <LocalAccount wcm:action=\"add\"><Name>oasys</Name><Group>Administrators</Group><Password><Value>{}</Value><PlainText>true</PlainText></Password></LocalAccount>\n        </LocalAccounts>\n      </UserAccounts>\n",
            xml_escape(password)
        ),
    );
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\n  <settings pass=\"windowsPE\">\n{windows_pe}  </settings>\n  <settings pass=\"specialize\">\n{specialize}  </settings>\n  <settings pass=\"oobeSystem\">\n{oobe}  </settings>\n</unattend>\n"
    )
}

/// Script exécuté par `SetupComplete.cmd` (LocalSystem, avant toute ouverture de session) :
/// pilote réseau virtio, agent en tâche planifiée au démarrage, pare-feu, puis extinction.
pub fn setup_script() -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
Start-Transcript -Path C:\Oasys\setup.log
foreach ($drive in Get-PSDrive -PSProvider FileSystem) {{
  $netkvm = Join-Path $drive.Root 'NetKVM\w11\ARM64'
  if (Test-Path $netkvm) {{ pnputil /add-driver "$netkvm\*.inf" /install | Out-Null }}
}}
New-Item -ItemType Directory -Force 'C:\Program Files\Oasys' | Out-Null
Copy-Item C:\Oasys\setup\oasys-guest-agent.exe 'C:\Program Files\Oasys\' -Force
$action = New-ScheduledTaskAction -Execute 'C:\Program Files\Oasys\oasys-guest-agent.exe' -Argument '--tcp 0.0.0.0:{AGENT_PORT}'
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'OasysGuestAgent' -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
New-NetFirewallRule -DisplayName 'oasys-guest-agent' -Direction Inbound -Protocol TCP -LocalPort {AGENT_PORT} -Action Allow | Out-Null
powercfg /hibernate off
Remove-Item -Force -ErrorAction SilentlyContinue C:\Windows\Panther\unattend.xml
Remove-Item -Recurse -Force C:\Oasys\setup
Stop-Transcript
Stop-Computer -Force
"#
    )
}

const SETUP_COMPLETE: &str = "@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Oasys\\setup\\setup.ps1\r\n";

/// Ligne de commande de l'installation : HVF, `virt`, UEFI, NVMe, médias en USB, sans écran.
pub fn install_args(
    tools: &QemuTools,
    options: &WindowsBuildOptions,
    work: &Path,
    tpm_socket: Option<&Path>,
) -> Vec<String> {
    let cdrom = |id: &str, file: &Path, boot: Option<u32>| {
        let mut device = format!("usb-storage,bus=xhci.0,drive={id}");
        if let Some(index) = boot {
            device.push_str(&format!(",bootindex={index}"));
        }
        [
            "-drive".to_string(),
            format!(
                "if=none,id={id},format=raw,media=cdrom,readonly=on,file={}",
                file.display()
            ),
            "-device".to_string(),
            device,
        ]
    };
    let mut args: Vec<String> = [
        "-accel",
        "hvf",
        "-machine",
        "virt,highmem=on",
        "-cpu",
        "host",
        "-nodefaults",
        "-display",
        "none",
        "-monitor",
        "none",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend([
        "-smp".into(),
        options.cpus.max(1).to_string(),
        "-m".into(),
        format!("{}M", options.memory_mib),
        "-serial".into(),
        format!("file:{}", work.join("install.log").display()),
        "-qmp".into(),
        format!(
            "unix:{},server=on,wait=off",
            work.join("qmp.sock").display()
        ),
        "-drive".into(),
        format!(
            "if=pflash,format=raw,readonly=on,file={}",
            tools.firmware.display()
        ),
        "-drive".into(),
        format!(
            "if=pflash,format=raw,file={}",
            work.join("efivars.fd").display()
        ),
        "-device".into(),
        "qemu-xhci,id=xhci".into(),
        "-device".into(),
        "usb-kbd,bus=xhci.0".into(),
        "-drive".into(),
        format!(
            "if=none,id=root,format=raw,file={},cache=writeback,discard=unmap",
            work.join("disk.img").display()
        ),
        "-device".into(),
        "nvme,drive=root,serial=oasys-root,bootindex=1".into(),
        "-device".into(),
        "virtio-rng-pci".into(),
    ]);
    args.extend(cdrom("install", &options.iso, Some(0)));
    args.extend(cdrom("drivers", &options.drivers, None));
    args.extend(cdrom("unattend", &work.join("unattend.iso"), None));
    if let Some(socket) = tpm_socket {
        args.extend([
            "-chardev".into(),
            format!("socket,id=chrtpm,path={}", socket.display()),
            "-tpmdev".into(),
            "emulator,id=tpm0,chardev=chrtpm".into(),
            "-device".into(),
            "tpm-tis-device,tpmdev=tpm0".into(),
        ]);
    }
    args
}

fn random_password() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::rng();
    let body: String = (0..24)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect();
    format!("{body}-9a")
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("exécution de {program}"))?;
    if !status.success() {
        bail!("{program} {} a échoué ({status})", args.join(" "));
    }
    Ok(())
}

/// Média d'installation : `autounattend.xml` à la racine, agent et scripts sous `oasys/`.
fn build_unattend_iso(work: &Path, options: &WindowsBuildOptions, agent: &Path) -> Result<()> {
    let media = work.join("unattend");
    let oasys = media.join("oasys");
    std::fs::create_dir_all(&oasys).with_context(|| format!("création de {}", oasys.display()))?;
    std::fs::write(
        media.join("autounattend.xml"),
        autounattend_xml(
            &options.edition,
            options.product_key.as_deref(),
            &random_password(),
        ),
    )?;
    std::fs::write(oasys.join("setup.ps1"), setup_script())?;
    std::fs::write(oasys.join("SetupComplete.cmd"), SETUP_COMPLETE)?;
    std::fs::copy(agent, oasys.join("oasys-guest-agent.exe"))
        .with_context(|| format!("copie de {}", agent.display()))?;
    let iso = work.join("unattend.iso");
    let iso_arg = iso.display().to_string();
    let media_arg = media.display().to_string();
    run(
        "hdiutil",
        &[
            "makehybrid",
            "-quiet",
            "-iso",
            "-joliet",
            "-default-volume-name",
            VOLUME_NAME,
            "-o",
            &iso_arg,
            &media_arg,
        ],
    )?;
    // Le mot de passe jetable du compte local ne survit pas au média.
    std::fs::remove_dir_all(&media).with_context(|| format!("suppression de {}", media.display()))
}

fn sparse_file(path: &Path, bytes: u64) -> Result<()> {
    let file =
        std::fs::File::create(path).with_context(|| format!("création de {}", path.display()))?;
    file.set_len(bytes)
        .with_context(|| format!("dimensionnement de {}", path.display()))
}

/// Appuie sur Entrée pendant `BOOT_KEY_WINDOW` (invite « Press any key to boot from CD »).
fn press_boot_key(qmp: &Path) -> Result<()> {
    let deadline = Instant::now() + BOOT_KEY_WINDOW;
    let stream = loop {
        match UnixStream::connect(qmp) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
            Err(error) => return Err(error).context("socket QMP de QEMU"),
        }
    };
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    let mut line = String::new();
    reader.read_line(&mut line)?;
    writeln!(writer, r#"{{"execute":"qmp_capabilities"}}"#)?;
    line.clear();
    reader.read_line(&mut line)?;
    while Instant::now() < deadline {
        writeln!(
            writer,
            r#"{{"execute":"send-key","arguments":{{"keys":[{{"type":"qcode","data":"ret"}}]}}}}"#
        )?;
        line.clear();
        reader.read_line(&mut line)?;
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn default_agent() -> PathBuf {
    PathBuf::from("target/aarch64-pc-windows-msvc/release/oasys-guest-agent.exe")
}

/// Registre local d'Oasys (HTTP) : `127.0.0.1`, `localhost` ou `[::1]`.
fn is_local_registry(registry: &str) -> bool {
    let host = registry.rsplit_once(':').map_or(registry, |(h, _)| h);
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

pub fn build_windows(paths: &OasysPaths, options: &WindowsBuildOptions) -> Result<()> {
    let tools = locate_qemu().context(
        "qemu-system-aarch64 et son firmware EDK2 introuvables : `brew install qemu` (voir `oasys doctor`)",
    )?;
    for (what, path) in [
        ("ISO Windows", &options.iso),
        ("ISO virtio-win", &options.drivers),
    ] {
        if !path.is_file() {
            bail!("{what} introuvable : {}", path.display());
        }
    }
    let agent = options.agent.clone().unwrap_or_else(default_agent);
    if !agent.is_file() {
        bail!(
            "agent Windows introuvable ({}) : `cargo xwin build --release -p oasys-guest-agent --target aarch64-pc-windows-msvc` (licence du SDK Microsoft à accepter)",
            agent.display()
        );
    }
    let reference = ImageReference::parse(&options.tag)
        .with_context(|| format!("référence d'image {}", options.tag))?;

    let work = paths.root.join("vm/images").join(format!(
        "windows-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&work).with_context(|| format!("création de {}", work.display()))?;
    sparse_file(&work.join("disk.img"), options.disk_gib << 30)?;
    sparse_file(&work.join("efivars.fd"), UEFI_VARS_BYTES)?;
    build_unattend_iso(&work, options, &agent)?;

    let tpm_socket = work.join("swtpm.sock");
    let tpm = match &tools.swtpm {
        Some(swtpm) => {
            let state = work.join("tpm");
            std::fs::create_dir_all(&state)?;
            let child = Command::new(swtpm)
                .args([
                    "socket",
                    "--tpm2",
                    "--tpmstate",
                    &format!("dir={}", state.display()),
                    "--ctrl",
                    &format!("type=unixio,path={}", tpm_socket.display()),
                ])
                .stdout(Stdio::null())
                .spawn()
                .context("démarrage de swtpm")?;
            let deadline = Instant::now() + Duration::from_secs(10);
            while !tpm_socket.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            Some(Reaped(child))
        }
        None => {
            println!("swtpm absent : contrôle TPM de l'installation levé (LabConfig)");
            None
        }
    };

    let args = install_args(
        &tools,
        options,
        &work,
        tpm.as_ref().map(|_| tpm_socket.as_path()),
    );
    println!(
        "Installation de Windows sans écran ({} vCPU, {} Mio, disque {} Gio) — journal série : {}",
        options.cpus,
        options.memory_mib,
        options.disk_gib,
        work.join("install.log").display()
    );
    let mut qemu = Reaped(
        Command::new(&tools.binary)
            .args(&args)
            .stdout(Stdio::null())
            .spawn()
            .context("démarrage de QEMU")?,
    );
    press_boot_key(&work.join("qmp.sock"))?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = qemu.0.try_wait()? {
            break status;
        }
        if started.elapsed() > INSTALL_TIMEOUT {
            bail!(
                "installation non terminée après {} h : voir {}",
                INSTALL_TIMEOUT.as_secs() / 3600,
                work.join("install.log").display()
            );
        }
        std::thread::sleep(Duration::from_secs(5));
    };
    drop(tpm);
    if !status.success() {
        bail!("QEMU s'est arrêté en erreur ({status})");
    }
    std::fs::remove_file(work.join("unattend.iso"))?;
    println!(
        "✔ installation terminée en {} min",
        started.elapsed().as_secs() / 60
    );

    let config: VmConfigJson = serde_json::from_value(serde_json::json!({
        "version": 1,
        "os": "windows",
        "arch": "arm64",
        "cpuCountMin": 2,
        "cpuCount": options.cpus,
        "memorySizeMin": 4u64 << 30,
        "memorySize": options.memory_mib << 20,
        "diskFormat": "raw",
    }))?;
    let runtime = tokio::runtime::Runtime::new()?;
    let url = runtime.block_on(push_vm_image(VmImagePush {
        reference: &reference,
        auth: &RegistryAuth::Anonymous,
        insecure: is_local_registry(&reference.registry),
        config: &config,
        disk: &work.join("disk.img"),
        nvram: &work.join("efivars.fd"),
    }))?;
    println!("✔ image publiée : {} ({url})", reference.canonical());
    println!("  disque conservé dans {}", work.display());
    Ok(())
}

#[derive(Debug, Clone)]
pub struct MacosBuildOptions {
    /// Image macOS Tart de départ (ex. `ghcr.io/cirruslabs/macos-tahoe-base:latest`).
    pub from: String,
    /// `oasys-guest-agent` compilé pour l'hôte (darwin/arm64).
    pub agent: Option<PathBuf>,
    pub tag: String,
}

pub const MACOS_AGENT_PATH: &str = "usr/local/libexec/oasys-guest-agent";
pub const MACOS_DAEMON_PLIST: &str = "Library/LaunchDaemons/dev.oasys.guest-agent.plist";

/// LaunchDaemon de l'agent : écoute vsock (mode par défaut sous macOS), relancé s'il s'arrête.
pub fn launch_daemon_plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.oasys.guest-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/{MACOS_AGENT_PATH}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/var/log/oasys-guest-agent.log</string>
</dict>
</plist>
"#
    )
}

/// Sortie plist d'un outil système convertie en JSON (`plutil`).
fn plist_json(program: &str, args: &[&str]) -> Result<serde_json::Value> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("exécution de {program}"))?;
    if !output.status.success() {
        bail!(
            "{program} {} : {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let mut plutil = Command::new("plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("exécution de plutil")?;
    plutil
        .stdin
        .take()
        .context("entrée de plutil")?
        .write_all(&output.stdout)?;
    let converted = plutil.wait_with_output()?;
    if !converted.status.success() {
        bail!("plutil : sortie de {program} illisible");
    }
    Ok(serde_json::from_slice(&converted.stdout)?)
}

/// `hdiutil attach -plist` : (disque entier, partition APFS).
pub fn attached_apfs(attach: &serde_json::Value) -> Option<(String, String)> {
    let entities = attach["system-entities"].as_array()?;
    let whole = entities
        .iter()
        .filter_map(|e| e["dev-entry"].as_str())
        .min_by_key(|dev| dev.len())?;
    let apfs = entities
        .iter()
        .find(|e| e["content-hint"] == "Apple_APFS")?["dev-entry"]
        .as_str()?;
    Some((
        whole.to_string(),
        apfs.trim_start_matches("/dev/").to_string(),
    ))
}

/// `diskutil apfs list -plist` : volume de rôle Data du conteneur porté par `store`.
pub fn data_volume(apfs: &serde_json::Value, store: &str) -> Option<String> {
    apfs["Containers"].as_array()?.iter().find(|c| {
        c["PhysicalStores"]
            .as_array()
            .is_some_and(|s| s.iter().any(|p| p["DeviceIdentifier"] == store))
    })?["Volumes"]
        .as_array()?
        .iter()
        .find(|v| {
            v["Roles"]
                .as_array()
                .is_some_and(|r| r.iter().any(|role| role == "Data"))
        })?["DeviceIdentifier"]
        .as_str()
        .map(str::to_string)
}

/// Image disque attachée, détachée même en cas d'erreur.
struct Attached(String);

impl Drop for Attached {
    fn drop(&mut self) {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force", &self.0])
            .stdout(Stdio::null())
            .status();
    }
}

/// Installe l'agent et son LaunchDaemon (root:wheel) sur le volume Data du disque macOS brut.
/// `sudo` est demandé pour activer la propriété des fichiers sur le volume monté.
fn install_macos_agent(disk: &Path, agent: &Path) -> Result<()> {
    let disk_arg = disk.display().to_string();
    let attach = plist_json(
        "hdiutil",
        &[
            "attach",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-nomount",
            "-plist",
            &disk_arg,
        ],
    )?;
    let (whole, store) =
        attached_apfs(&attach).context("aucune partition APFS dans le disque de l'image")?;
    let _attached = Attached(whole);
    let volume = data_volume(
        &plist_json("diskutil", &["apfs", "list", "-plist"])?,
        &store,
    )
    .context("volume Data introuvable : image macOS inattendue")?;
    run("diskutil", &["mount", &volume])?;
    let info = plist_json("diskutil", &["info", "-plist", &volume])?;
    let mount = info["MountPoint"]
        .as_str()
        .filter(|m| !m.is_empty())
        .context("volume Data non monté")?
        .to_string();
    let agent_target = format!("{mount}/{MACOS_AGENT_PATH}");
    let plist_target = format!("{mount}/{MACOS_DAEMON_PLIST}");
    let plist_source = std::env::temp_dir().join("dev.oasys.guest-agent.plist");
    std::fs::write(&plist_source, launch_daemon_plist())?;
    let agent_source = agent.display().to_string();
    let plist_source_arg = plist_source.display().to_string();
    println!("Installation de l'agent sur {mount} (sudo requis pour la propriété root:wheel)");
    let installed = run("sudo", &["diskutil", "enableOwnership", &mount])
        .and_then(|()| {
            run(
                "sudo",
                &[
                    "install",
                    "-d",
                    "-o",
                    "root",
                    "-g",
                    "wheel",
                    "-m",
                    "755",
                    &format!("{mount}/usr/local/libexec"),
                ],
            )
        })
        .and_then(|()| {
            run(
                "sudo",
                &[
                    "install",
                    "-o",
                    "root",
                    "-g",
                    "wheel",
                    "-m",
                    "755",
                    &agent_source,
                    &agent_target,
                ],
            )
        })
        .and_then(|()| {
            run(
                "sudo",
                &[
                    "install",
                    "-o",
                    "root",
                    "-g",
                    "wheel",
                    "-m",
                    "644",
                    &plist_source_arg,
                    &plist_target,
                ],
            )
        });
    let _ = std::fs::remove_file(&plist_source);
    let unmounted = run("diskutil", &["unmount", &volume]);
    installed?;
    unmounted
}

fn default_host_agent() -> PathBuf {
    PathBuf::from("target/release/oasys-guest-agent")
}

pub fn build_macos(paths: &OasysPaths, options: &MacosBuildOptions) -> Result<()> {
    let agent = options.agent.clone().unwrap_or_else(default_host_agent);
    if !agent.is_file() {
        bail!(
            "agent macOS introuvable ({}) : `cargo build --release -p oasys-guest-agent`",
            agent.display()
        );
    }
    let from = ImageReference::parse(&options.from)
        .with_context(|| format!("référence d'image {}", options.from))?;
    let reference = ImageReference::parse(&options.tag)
        .with_context(|| format!("référence d'image {}", options.tag))?;
    let root = paths.root.join("vm/images");
    std::fs::create_dir_all(&root)?;
    let state = std::sync::Arc::new(oasys_cri_state::CriStore::open(&root.join("store.lilia"))?);
    let store = oasys_image::ImageStore::new(root.join("store"), state)?;
    let runtime = tokio::runtime::Runtime::new()?;
    println!(
        "Téléchargement de {} (plusieurs Gio à la première fois)",
        from.canonical()
    );
    let record = runtime.block_on(
        oasys_image::Puller::new(store.clone(), None).pull(&from, &RegistryAuth::Anonymous),
    )?;
    let info = record
        .vm
        .clone()
        .filter(|vm| vm.os == "darwin")
        .with_context(|| {
            format!(
                "{} n'est pas une image de VM macOS (format Tart)",
                from.canonical()
            )
        })?;
    let build_id = format!("build-{}", record.id.trim_start_matches("sha256:"));
    let files = store.clone_vm(&record, &build_id)?;
    install_macos_agent(&files.disk, &agent)?;

    let config: VmConfigJson = serde_json::from_value(serde_json::json!({
        "version": 1,
        "os": "darwin",
        "arch": "arm64",
        "cpuCount": info.cpu_count,
        "memorySize": info.memory_bytes,
        "hardwareModel": info.hardware_model,
        "diskFormat": "raw",
    }))?;
    let url = runtime.block_on(push_vm_image(VmImagePush {
        reference: &reference,
        auth: &RegistryAuth::Anonymous,
        insecure: is_local_registry(&reference.registry),
        config: &config,
        disk: &files.disk,
        nvram: &files.nvram,
    }))?;
    store.remove_sandbox(&build_id)?;
    println!(
        "✔ image oasys-ready publiée : {} ({url})",
        reference.canonical()
    );
    Ok(())
}

/// Archive du runner GitHub Actions osx-arm64 épinglé par `ci_runners`.
fn runner_archive_url() -> String {
    format!(
        "https://github.com/actions/runner/releases/download/v{v}/actions-runner-osx-arm64-{v}.tar.gz",
        v = crate::ci_runners::RUNNER_VERSION
    )
}

/// Couche de l'image : le contenu de l'archive du runner sous `actions-runner/`.
pub fn runner_layer(archive: &[u8]) -> Result<Vec<u8>> {
    let mut source = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut layer = tar::Builder::new(Vec::new());
    layer.follow_symlinks(false);
    for entry in source.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let relative = path.strip_prefix("./").unwrap_or(&path);
        if relative.as_os_str().is_empty() {
            continue;
        }
        let target = Path::new("actions-runner").join(relative);
        let mut header = entry.header().clone();
        match entry.header().entry_type() {
            tar::EntryType::Symlink | tar::EntryType::Link => {
                let link = entry
                    .link_name()?
                    .context("lien sans cible dans l'archive du runner")?
                    .into_owned();
                layer.append_link(&mut header, &target, link)?;
            }
            _ => layer.append_data(&mut header, &target, &mut entry)?,
        }
    }
    Ok(layer.into_inner()?)
}

/// `oasys vm image build darwin-runner` : image darwin/arm64 du runner (runtime Darwin), le
/// runner déjà extrait pour qu'un job ne le retélécharge pas.
pub fn build_darwin_runner(tag: &str) -> Result<()> {
    let reference = ImageReference::parse(tag)?;
    let url = runner_archive_url();
    println!("téléchargement du runner ({url})");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let archive = rt.block_on(async {
        anyhow::Ok(
            reqwest::get(&url)
                .await?
                .error_for_status()?
                .bytes()
                .await?,
        )
    })?;
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&archive));
    if digest != crate::ci_runners::RUNNER_OSX_ARM64_SHA256 {
        bail!(
            "SHA-256 du runner inattendu : {digest} (attendu {})",
            crate::ci_runners::RUNNER_OSX_ARM64_SHA256
        );
    }
    let layer_tar = runner_layer(&archive)?;
    let insecure = is_local_registry(&reference.registry);
    let manifest = rt.block_on(push_darwin_image(DarwinImagePush {
        reference: &reference,
        auth: &RegistryAuth::Anonymous,
        insecure,
        layer_tar,
    }))?;
    println!("✔ {tag} publié ({manifest})");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> WindowsBuildOptions {
        WindowsBuildOptions {
            iso: "/isos/Win11_ARM64.iso".into(),
            drivers: "/isos/virtio-win.iso".into(),
            agent: None,
            tag: "127.0.0.1:5050/oasys/windows-11:arm64".into(),
            cpus: 4,
            memory_mib: 8192,
            disk_gib: 64,
            edition: "Windows 11 Pro".into(),
            product_key: None,
        }
    }

    #[test]
    fn unattend_targets_arm64_and_hides_online_oobe() {
        let xml = autounattend_xml("Windows 11 Pro & N", None, "p<w>");
        assert!(xml.contains("processorArchitecture=\"arm64\""));
        assert!(!xml.contains("processorArchitecture=\"amd64\""));
        assert!(xml.contains("<Value>Windows 11 Pro &amp; N</Value>"));
        assert!(xml.contains("<Value>p&lt;w&gt;</Value>"));
        assert!(xml.contains("BypassTPMCheck"));
        assert!(xml.contains("<HideOnlineAccountScreens>true</HideOnlineAccountScreens>"));
        assert!(xml.contains("<ProductKey><WillShowUI>Never</WillShowUI></ProductKey>"));
        assert!(xml.contains("SetupComplete.cmd"));
        let keyed = autounattend_xml("Windows 11 Pro", Some("AAAAA-BBBBB"), "x");
        assert!(keyed.contains("<Key>AAAAA-BBBBB</Key>"));
    }

    #[test]
    fn setup_installs_agent_and_powers_off() {
        let script = setup_script();
        assert!(script.contains("--tcp 0.0.0.0:7447"));
        assert!(script.contains("-LocalPort 7447"));
        assert!(script.contains("NetKVM\\w11\\ARM64"));
        assert!(script.trim_end().ends_with("Stop-Computer -Force"));
    }

    #[test]
    fn install_boots_the_iso_once_then_the_disk() {
        let tools = QemuTools {
            binary: "/opt/homebrew/bin/qemu-system-aarch64".into(),
            firmware: "/opt/homebrew/share/qemu/edk2-aarch64-code.fd".into(),
            swtpm: None,
        };
        let args = install_args(&tools, &options(), Path::new("/w"), None).join(" ");
        assert!(args.contains("-accel hvf"));
        assert!(args.contains("-display none"));
        assert!(args.contains("nvme,drive=root,serial=oasys-root,bootindex=1"));
        assert!(args.contains("usb-storage,bus=xhci.0,drive=install,bootindex=0"));
        assert!(args.contains("file=/isos/virtio-win.iso"));
        assert!(args.contains("file=/w/unattend.iso"));
        assert!(!args.contains("tpm-tis-device"));
        let with_tpm = install_args(&tools, &options(), Path::new("/w"), Some(Path::new("/w/t")));
        assert!(with_tpm.join(" ").contains("socket,id=chrtpm,path=/w/t"));
    }

    #[test]
    fn macos_agent_lands_on_the_data_volume() {
        let attach = serde_json::json!({"system-entities": [
            {"dev-entry": "/dev/disk7", "content-hint": "GUID_partition_scheme"},
            {"dev-entry": "/dev/disk7s1", "content-hint": "Apple_APFS_ISC"},
            {"dev-entry": "/dev/disk7s2", "content-hint": "Apple_APFS"},
            {"dev-entry": "/dev/disk7s3", "content-hint": "Apple_APFS_Recovery"}
        ]});
        assert_eq!(
            attached_apfs(&attach),
            Some(("/dev/disk7".to_string(), "disk7s2".to_string()))
        );
        let apfs = serde_json::json!({"Containers": [
            {"PhysicalStores": [{"DeviceIdentifier": "disk0s2"}],
             "Volumes": [{"DeviceIdentifier": "disk3s5", "Roles": ["Data"]}]},
            {"PhysicalStores": [{"DeviceIdentifier": "disk7s2"}],
             "Volumes": [{"DeviceIdentifier": "disk8s1", "Roles": ["System"]},
                         {"DeviceIdentifier": "disk8s5", "Roles": ["Data"]}]}
        ]});
        assert_eq!(data_volume(&apfs, "disk7s2").as_deref(), Some("disk8s5"));
        assert_eq!(data_volume(&apfs, "disk9s2"), None);
        let plist = launch_daemon_plist();
        assert!(plist.contains("<string>/usr/local/libexec/oasys-guest-agent</string>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
    }

    #[test]
    fn qemu_is_located_from_its_prefix() {
        let prefix = tempfile::tempdir().expect("tmp");
        let bin = prefix.path().join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        std::fs::write(bin.join("qemu-system-aarch64"), b"").expect("qemu");
        assert_eq!(
            locate_qemu_in(std::slice::from_ref(&bin)),
            None,
            "firmware absent"
        );
        let share = prefix.path().join("share/qemu");
        std::fs::create_dir_all(&share).expect("share");
        std::fs::write(share.join("edk2-aarch64-code.fd"), b"").expect("fd");
        let tools = locate_qemu_in(&[bin]).expect("qemu");
        assert!(tools.firmware.ends_with("share/qemu/edk2-aarch64-code.fd"));
        assert!(tools.swtpm.is_none());
        assert!(is_local_registry("127.0.0.1:5050") && !is_local_registry("ghcr.io"));
    }

    #[test]
    fn runner_archive_is_rerooted_under_actions_runner() {
        let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(3);
        header.set_mode(0o755);
        header.set_cksum();
        archive
            .append_data(&mut header, "./run.sh", &b"ok\n"[..])
            .unwrap();
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        link.set_mode(0o777);
        link.set_cksum();
        archive
            .append_link(&mut link, "./bin/latest", "run.sh")
            .unwrap();
        let gz = archive.into_inner().unwrap().finish().unwrap();
        let layer = runner_layer(&gz).unwrap();
        let mut entries = tar::Archive::new(&layer[..]);
        let names = entries
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path().unwrap().display().to_string(),
                    e.header().mode().unwrap() & 0o777,
                    e.link_name().unwrap().map(|l| l.display().to_string()),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                ("actions-runner/run.sh".to_string(), 0o755, None),
                (
                    "actions-runner/bin/latest".to_string(),
                    0o777,
                    Some("run.sh".to_string())
                ),
            ]
        );
    }
}
