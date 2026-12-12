//! Images de VM macOS et Windows au format OCI de Tart (cirruslabs/tart, ADR-010) :
//! couche `config` (JSON de la VM), morceaux de disque `disk.v2` compressés en LZ4 (cadrage
//! Apple `compression_stream`), puis couche `nvram` brute. Les images Windows produites par
//! `oasys vm image build windows` suivent la même disposition (`os: "windows"`, la couche
//! `nvram` porte les variables UEFI).

use crate::error::{ImageError, Result, io};
use crate::rootfs::clone_file;
use crate::store::{ImageRecord, ImageStore, LayerRecord};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const TART_CONFIG: &str = "application/vnd.cirruslabs.tart.config.v1";
pub const TART_DISK_V2: &str = "application/vnd.cirruslabs.tart.disk.v2";
pub const TART_DISK_V1: &str = "application/vnd.cirruslabs.tart.disk.v1";
pub const TART_ASIF_OVERLAY: &str = "application/vnd.cirruslabs.tart.disk.asif.overlay.v1";
pub const TART_NVRAM: &str = "application/vnd.cirruslabs.tart.nvram.v1";
/// Annotation de couche : taille décompressée du morceau de disque.
pub const UNCOMPRESSED_SIZE: &str = "org.cirruslabs.tart.uncompressed-size";
/// Annotation de couche : SHA-256 des octets décompressés (`sha256:<hex>`).
pub const UNCOMPRESSED_DIGEST: &str = "org.cirruslabs.tart.uncompressed-content-digest";
/// Annotation de manifest : taille totale du disque.
pub const UNCOMPRESSED_DISK_SIZE: &str = "org.cirruslabs.tart.uncompressed-disk-size";
/// Taille décompressée maximale d'un morceau de disque (`DiskV2.layerLimitBytes`).
pub const CHUNK_BYTES: usize = 512 * 1024 * 1024;
/// Taille des blocs du cadrage LZ4 d'Apple.
pub const LZ4_BLOCK_BYTES: usize = 64 * 1024;

const BLOCK_COMPRESSED: &[u8; 4] = b"bv41";
const BLOCK_RAW: &[u8; 4] = b"bv4-";
const BLOCK_END: &[u8; 4] = b"bv4$";
/// Garde-fou : un bloc Apple ne dépasse jamais quelques centaines de KiB.
const MAX_BLOCK: usize = 4 * 1024 * 1024;

/// `config.json` d'une VM Tart (champs utiles ; `hardwareModel`/`ecid` en base64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmConfigJson {
    pub version: u32,
    #[serde(default = "darwin")]
    pub os: String,
    #[serde(default = "arm64")]
    pub arch: String,
    #[serde(default)]
    pub cpu_count_min: u32,
    pub cpu_count: u32,
    #[serde(default)]
    pub memory_size_min: u64,
    pub memory_size: u64,
    #[serde(default)]
    pub mac_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecid: Option<String>,
    #[serde(default = "raw")]
    pub disk_format: String,
}

fn darwin() -> String {
    "darwin".into()
}
fn arm64() -> String {
    "arm64".into()
}
fn raw() -> String {
    "raw".into()
}

/// Description d'une image de VM retenue dans le store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmImageInfo {
    /// `darwin` (macOS) ou `windows`.
    pub os: String,
    pub cpu_count: u32,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
    /// `VZMacHardwareModel` en base64 (macOS uniquement).
    #[serde(default)]
    pub hardware_model: String,
}

/// Fichiers d'une VM : disque brut et NVRAM (macOS) ou variables UEFI (Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmFiles {
    pub disk: PathBuf,
    pub nvram: PathBuf,
}

/// L'image est-elle une VM au format Tart (première couche = config Tart) ?
pub fn is_vm_image(layer_media_types: &[&str]) -> bool {
    layer_media_types.first() == Some(&TART_CONFIG)
}

/// Vérifie la disposition (config, morceaux disk.v2, nvram) et lit la configuration.
pub fn describe(layers: &[LayerRecord], config_json: &[u8]) -> Result<VmImageInfo> {
    let invalid = |reason: String| ImageError::VmImage(reason);
    let (first, rest) = layers
        .split_first()
        .ok_or_else(|| invalid("aucune couche".into()))?;
    let (last, disks) = rest
        .split_last()
        .ok_or_else(|| invalid("couche nvram absente".into()))?;
    if first.media_type != TART_CONFIG || last.media_type != TART_NVRAM {
        return Err(invalid("couches attendues : config, disque…, nvram".into()));
    }
    if disks.is_empty() {
        return Err(invalid("aucun morceau de disque".into()));
    }
    for layer in disks {
        match layer.media_type.as_str() {
            TART_DISK_V2 => {}
            TART_DISK_V1 => {
                return Err(invalid(
                    "disque Tart v1 : republier l'image avec un Tart récent".into(),
                ));
            }
            TART_ASIF_OVERLAY => {
                return Err(invalid(
                    "images Tart empilées (ASIF) non prises en charge".into(),
                ));
            }
            other => return Err(invalid(format!("couche inattendue {other}"))),
        }
    }
    let config: VmConfigJson = serde_json::from_slice(config_json)?;
    if config.arch != "arm64" {
        return Err(invalid(format!(
            "architecture {} : seule arm64 est virtualisable",
            config.arch
        )));
    }
    if config.disk_format != "raw" {
        return Err(invalid(format!(
            "format de disque {} non pris en charge (raw)",
            config.disk_format
        )));
    }
    let hardware_model = match config.os.as_str() {
        "darwin" => config
            .hardware_model
            .clone()
            .filter(|m| !m.is_empty())
            .ok_or_else(|| invalid("hardwareModel absent d'une image macOS".into()))?,
        "windows" => String::new(),
        other => {
            return Err(invalid(format!(
                "OS invité {other} non pris en charge (darwin, windows)"
            )));
        }
    };
    let disk_bytes = disks.iter().map(uncompressed_size).sum::<Result<u64>>()?;
    Ok(VmImageInfo {
        os: config.os,
        cpu_count: config.cpu_count,
        memory_bytes: config.memory_size,
        disk_bytes,
        hardware_model,
    })
}

fn uncompressed_size(layer: &LayerRecord) -> Result<u64> {
    layer
        .annotations
        .get(UNCOMPRESSED_SIZE)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            ImageError::VmImage(format!(
                "{} : annotation {UNCOMPRESSED_SIZE} absente",
                layer.digest
            ))
        })
}

fn read_u32(reader: &mut impl Read) -> std::io::Result<u32> {
    let mut bytes = [0u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Décode un flux LZ4 au cadrage Apple et appelle `sink` pour chaque bloc décodé. Un bloc
/// compressé peut référencer le bloc précédent (dictionnaire), conservé ici.
pub fn decode_apple_lz4(
    mut reader: impl Read,
    mut sink: impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let corrupt = |reason: &str| ImageError::VmImage(format!("flux LZ4 Apple invalide : {reason}"));
    let mut previous: Vec<u8> = Vec::new();
    let mut encoded = Vec::new();
    let mut total = 0u64;
    loop {
        let mut magic = [0u8; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|_| corrupt("fin de flux sans bv4$"))?;
        let block = match &magic {
            BLOCK_END => return Ok(total),
            BLOCK_COMPRESSED => {
                let decoded =
                    read_u32(&mut reader).map_err(|_| corrupt("en-tête tronqué"))? as usize;
                let size = read_u32(&mut reader).map_err(|_| corrupt("en-tête tronqué"))? as usize;
                if decoded > MAX_BLOCK || size > MAX_BLOCK {
                    return Err(corrupt("bloc trop grand"));
                }
                encoded.resize(size, 0);
                reader
                    .read_exact(&mut encoded)
                    .map_err(|_| corrupt("bloc tronqué"))?;
                let mut out = vec![0u8; decoded];
                let written =
                    lz4_flex::block::decompress_into_with_dict(&encoded, &mut out, &previous)
                        .map_err(|e| corrupt(&e.to_string()))?;
                if written != decoded {
                    return Err(corrupt("taille décodée incohérente"));
                }
                out
            }
            BLOCK_RAW => {
                let size = read_u32(&mut reader).map_err(|_| corrupt("en-tête tronqué"))? as usize;
                if size > MAX_BLOCK {
                    return Err(corrupt("bloc trop grand"));
                }
                let mut out = vec![0u8; size];
                reader
                    .read_exact(&mut out)
                    .map_err(|_| corrupt("bloc tronqué"))?;
                out
            }
            _ => return Err(corrupt("en-tête de bloc inconnu")),
        };
        sink(&block)?;
        total += block.len() as u64;
        previous = block;
    }
}

/// Encode au cadrage Apple, en blocs indépendants de 64 KiB (décodables par Tart et Apple).
pub fn encode_apple_lz4(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len() / 4 + 16);
    for block in input.chunks(LZ4_BLOCK_BYTES) {
        let compressed = lz4_flex::block::compress(block);
        if compressed.len() < block.len() {
            output.extend_from_slice(BLOCK_COMPRESSED);
            output.extend_from_slice(&(block.len() as u32).to_le_bytes());
            output.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            output.extend_from_slice(&compressed);
        } else {
            output.extend_from_slice(BLOCK_RAW);
            output.extend_from_slice(&(block.len() as u32).to_le_bytes());
            output.extend_from_slice(block);
        }
    }
    output.extend_from_slice(BLOCK_END);
    output
}

/// Écrit `data` à `offset` en sautant les zones nulles (le fichier, tronqué à neuf, reste creux).
fn write_sparse(file: &mut std::fs::File, offset: u64, data: &[u8]) -> std::io::Result<()> {
    if data.iter().all(|b| *b == 0) {
        return Ok(());
    }
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

impl ImageStore {
    fn vm_dir(&self, image_id: &str) -> Result<PathBuf> {
        let hex = image_id.strip_prefix("sha256:").unwrap_or(image_id);
        Ok(self.root().join("vm").join(hex))
    }

    /// Disque et NVRAM de l'image, assemblés une seule fois depuis les blobs (creux).
    pub fn ensure_vm_files(&self, image: &ImageRecord) -> Result<VmFiles> {
        if image.vm.is_none() {
            return Err(ImageError::VmImage(format!(
                "{} n'est pas une image de VM",
                image.id
            )));
        }
        let dir = self.vm_dir(&image.id)?;
        let files = VmFiles {
            disk: dir.join("disk.img"),
            nvram: dir.join("nvram.bin"),
        };
        if files.disk.is_file() && files.nvram.is_file() {
            return Ok(files);
        }
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let partial = dir.join("disk.img.partial");
        let disks = &image.layers[1..image.layers.len() - 1];
        let total = disks.iter().map(uncompressed_size).sum::<Result<u64>>()?;
        let mut disk = std::fs::File::create(&partial).map_err(io(&partial))?;
        disk.set_len(total).map_err(io(&partial))?;
        let mut offset = 0u64;
        for layer in disks {
            let expected = uncompressed_size(layer)?;
            let blob = self.blob_path(&layer.digest)?;
            let reader = BufReader::new(std::fs::File::open(&blob).map_err(io(&blob))?);
            let mut hasher = Sha256::new();
            let mut position = offset;
            let decoded = decode_apple_lz4(reader, |block| {
                hasher.update(block);
                write_sparse(&mut disk, position, block).map_err(io(&partial))?;
                position += block.len() as u64;
                Ok(())
            })?;
            if decoded != expected {
                return Err(ImageError::VmImage(format!(
                    "{} : {decoded} octets décodés, {expected} annoncés",
                    layer.digest
                )));
            }
            if let Some(digest) = layer.annotations.get(UNCOMPRESSED_DIGEST)
                && let Some(hex) = digest.strip_prefix("sha256:")
            {
                let actual = hex::encode(hasher.finalize());
                if actual != hex {
                    return Err(ImageError::DigestMismatch {
                        expected: digest.clone(),
                        actual: format!("sha256:{actual}"),
                    });
                }
            }
            offset += expected;
        }
        disk.sync_all().map_err(io(&partial))?;
        let nvram = self.blob_path(&image.layers[image.layers.len() - 1].digest)?;
        std::fs::copy(&nvram, &files.nvram).map_err(io(&files.nvram))?;
        std::fs::rename(&partial, &files.disk).map_err(io(&files.disk))?;
        Ok(files)
    }

    /// Copie inscriptible (clone APFS) du disque et de la NVRAM pour la VM d'un sandbox.
    pub fn clone_vm(&self, image: &ImageRecord, sandbox_id: &str) -> Result<VmFiles> {
        let source = self.ensure_vm_files(image)?;
        let dir = self.sandbox_dir(sandbox_id);
        std::fs::create_dir_all(&dir).map_err(io(&dir))?;
        let target = VmFiles {
            disk: dir.join("vm-disk.img"),
            nvram: dir.join("vm-nvram.bin"),
        };
        for (from, to) in [(&source.disk, &target.disk), (&source.nvram, &target.nvram)] {
            if !to.exists() {
                clone_file(from, to)?;
            }
        }
        Ok(target)
    }
}

/// Une couche prête à pousser : octets (compressés pour le disque), type et annotations.
pub struct EncodedLayer {
    pub media_type: &'static str,
    pub data: Vec<u8>,
    pub annotations: BTreeMap<String, String>,
}

impl EncodedLayer {
    pub fn digest(&self) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(&self.data)))
    }
}

/// Découpe un disque brut en morceaux `disk.v2` de 512 MiB, encodés un par un (`each`
/// reçoit chaque couche : la mémoire reste bornée à un morceau).
pub fn encode_disk(path: &Path, mut each: impl FnMut(EncodedLayer) -> Result<()>) -> Result<u64> {
    let mut file = std::fs::File::open(path).map_err(io(path))?;
    let mut chunk = vec![0u8; CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let mut filled = 0;
        while filled < chunk.len() {
            let read = file.read(&mut chunk[filled..]).map_err(io(path))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            return Ok(total);
        }
        let plain = &chunk[..filled];
        let annotations = BTreeMap::from([
            (UNCOMPRESSED_SIZE.to_string(), filled.to_string()),
            (
                UNCOMPRESSED_DIGEST.to_string(),
                format!("sha256:{}", hex::encode(Sha256::digest(plain))),
            ),
        ]);
        each(EncodedLayer {
            media_type: TART_DISK_V2,
            data: encode_apple_lz4(plain),
            annotations,
        })?;
        total += filled as u64;
        if filled < chunk.len() {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(media_type: &str, size: Option<u64>) -> LayerRecord {
        LayerRecord {
            digest: format!("sha256:{}", "a".repeat(64)),
            media_type: media_type.into(),
            size: 1,
            annotations: size
                .map(|s| BTreeMap::from([(UNCOMPRESSED_SIZE.to_string(), s.to_string())]))
                .unwrap_or_default(),
        }
    }

    const MACOS_CONFIG: &str = r#"{"version":1,"os":"darwin","arch":"arm64","cpuCountMin":4,"cpuCount":4,
        "memorySizeMin":8589934592,"memorySize":8589934592,"macAddress":"7e:aa:bb:cc:dd:ee",
        "display":{"width":1024,"height":768},"hardwareModel":"YnBsaXN0","ecid":"YnBsaXN0","diskFormat":"raw"}"#;

    #[test]
    fn tart_layout_and_config_are_validated() {
        let layers = [
            layer(TART_CONFIG, None),
            layer(TART_DISK_V2, Some(100)),
            layer(TART_DISK_V2, Some(28)),
            layer(TART_NVRAM, None),
        ];
        let info = describe(&layers, MACOS_CONFIG.as_bytes()).expect("macOS");
        assert_eq!(
            (info.os.as_str(), info.cpu_count, info.disk_bytes),
            ("darwin", 4, 128)
        );
        assert_eq!(info.hardware_model, "YnBsaXN0");
        assert!(is_vm_image(&[TART_CONFIG, TART_DISK_V2]));
        assert!(!is_vm_image(&[
            "application/vnd.oci.image.layer.v1.tar+gzip"
        ]));

        let v1 = [
            layer(TART_CONFIG, None),
            layer(TART_DISK_V1, Some(1)),
            layer(TART_NVRAM, None),
        ];
        assert!(describe(&v1, MACOS_CONFIG.as_bytes()).is_err());
        let without_size = [
            layer(TART_CONFIG, None),
            layer(TART_DISK_V2, None),
            layer(TART_NVRAM, None),
        ];
        assert!(describe(&without_size, MACOS_CONFIG.as_bytes()).is_err());
        let windows = r#"{"version":1,"os":"windows","cpuCount":4,"memorySize":4294967296}"#;
        assert_eq!(
            describe(&layers, windows.as_bytes()).expect("windows").os,
            "windows"
        );
        let linux = r#"{"version":1,"os":"linux","cpuCount":2,"memorySize":1}"#;
        assert!(describe(&layers, linux.as_bytes()).is_err());
    }

    fn sample() -> Vec<u8> {
        let mut data = Vec::new();
        for i in 0..200_000u32 {
            data.extend_from_slice(format!("ligne {} {}\n", i, i % 7).as_bytes());
        }
        data.extend(std::iter::repeat_n(0u8, 300_000));
        data
    }

    #[test]
    fn apple_lz4_round_trip() {
        let data = sample();
        let encoded = encode_apple_lz4(&data);
        assert!(encoded.len() < data.len() / 2);
        let mut decoded = Vec::new();
        let total = decode_apple_lz4(encoded.as_slice(), |b| {
            decoded.extend_from_slice(b);
            Ok(())
        })
        .expect("decode");
        assert_eq!((total as usize, decoded == data), (data.len(), true));
        assert!(
            decode_apple_lz4(&encoded[..encoded.len() - 4], |_| Ok(())).is_err(),
            "bv4$ requis"
        );
        assert!(decode_apple_lz4(&b"xxxx"[..], |_| Ok(())).is_err());
    }

    /// Flux produit par le vrai `compression_stream` d'Apple (blocs chaînés par dictionnaire).
    #[cfg(target_os = "macos")]
    #[test]
    fn decodes_streams_from_apple_compression() {
        let dir = tempfile::tempdir().expect("tmp");
        let plain = dir.path().join("plain");
        let packed = dir.path().join("plain.lz4");
        let data = sample();
        std::fs::write(&plain, &data).expect("write");
        let status = std::process::Command::new("/usr/bin/compression_tool")
            .args(["-encode", "-a", "lz4", "-i"])
            .arg(&plain)
            .arg("-o")
            .arg(&packed)
            .status()
            .expect("compression_tool");
        assert!(status.success());
        let mut decoded = Vec::new();
        decode_apple_lz4(std::fs::File::open(&packed).expect("open"), |b| {
            decoded.extend_from_slice(b);
            Ok(())
        })
        .expect("decode");
        assert!(decoded == data, "contenu décodé différent");
    }

    #[test]
    fn disks_are_chunked_and_reassembled_sparse() {
        let dir = tempfile::tempdir().expect("tmp");
        let store_state = std::sync::Arc::new(
            oasys_cri_state::CriStore::open(&dir.path().join("state.lilia")).expect("state"),
        );
        let store = ImageStore::new(dir.path().join("store"), store_state).expect("store");
        let source = dir.path().join("disk.img");
        let mut content = vec![0u8; 3 * 1024 * 1024];
        content[1_000_000..1_000_011].copy_from_slice(b"oasys-disk!");
        std::fs::write(&source, &content).expect("write");

        let mut layers = vec![];
        let config =
            br#"{"version":1,"os":"windows","cpuCount":2,"memorySize":4294967296}"#.to_vec();
        let mut blobs = vec![(TART_CONFIG, config.clone(), BTreeMap::new())];
        encode_disk(&source, |layer| {
            blobs.push((layer.media_type, layer.data, layer.annotations));
            Ok(())
        })
        .expect("encode");
        blobs.push((TART_NVRAM, vec![7u8; 4096], BTreeMap::new()));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        for (media_type, data, annotations) in blobs {
            let digest = format!("sha256:{}", hex::encode(Sha256::digest(&data)));
            runtime
                .block_on(store.write_blob(&digest, &data))
                .expect("blob");
            layers.push(LayerRecord {
                digest,
                media_type: media_type.into(),
                size: data.len() as u64,
                annotations,
            });
        }
        let info = describe(&layers, &config).expect("describe");
        assert_eq!(info.disk_bytes, content.len() as u64);
        let record = ImageRecord {
            id: format!("sha256:{}", "b".repeat(64)),
            repo_tags: vec![],
            repo_digests: vec![],
            manifest_digest: String::new(),
            layers,
            config: Default::default(),
            architecture: "arm64".into(),
            os: "windows".into(),
            vm: Some(info),
            size_bytes: 0,
            pulled_at_ms: 0,
        };
        let files = store.clone_vm(&record, "sandbox-1").expect("clone");
        assert_eq!(std::fs::read(&files.disk).expect("disk"), content);
        assert_eq!(std::fs::read(&files.nvram).expect("nvram"), vec![7u8; 4096]);
    }
}
