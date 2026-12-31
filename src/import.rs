//! `oasys import`: a manifest from a Compose file.

mod compose;
mod manifest;
mod report;
mod translate;
mod variables;

use crate::cli::ImportArgs;
use crate::config::{ConfigError, Manifest, normalize_tld};
use crate::render::read_env_file;
use crate::state::write_file_ensuring_parent;
use anyhow::{Context, Result, bail};
use report::{Kind, Report};
use serde_yaml_ng::Value;
use std::path::{Path, PathBuf};
use translate::Request;
use variables::Variables;

/// Those Compose looks for, in its order.
const NAMES: [&str; 4] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

pub fn run(args: &ImportArgs) -> Result<()> {
    let tld = normalize_tld(&args.tld);
    if tld == "local" {
        return Err(ConfigError::ForbiddenLocalTld.into());
    }
    let file = match &args.file {
        Some(file) => file.clone(),
        None => NAMES
            .iter()
            .map(PathBuf::from)
            .find(|name| name.is_file())
            .context("aucun fichier Compose ici : donne son chemin")?,
    };
    if args
        .output
        .extension()
        .is_none_or(|extension| extension != "hcl")
    {
        bail!("le manifeste créé est en HCL : donne-lui l'extension .hcl");
    }
    if !args.dry_run {
        refuse_overwrite(&args.output, args.force)?;
    }
    let directory = |path: &Path| -> Result<PathBuf> {
        let path = std::path::absolute(path)?;
        Ok(path.parent().unwrap_or(&path).to_path_buf())
    };
    let request = Request {
        compose: &directory(&file)?,
        manifest: &directory(&args.output)?,
        project: args.project.as_deref(),
        tld: &tld,
        profiles: &args.profile,
    };
    let (hcl, report) =
        import(&file, &request).with_context(|| format!("import de {}", file.display()))?;
    if args.dry_run {
        print!("{hcl}");
        eprint!("{report}");
    } else {
        write_file_ensuring_parent(&args.output, &hcl)?;
        println!("{} créé depuis {}", args.output.display(), file.display());
        print!("{report}");
    }
    Ok(())
}

/// Oasys refuses a directory with both formats.
fn refuse_overwrite(output: &Path, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!("{} existe déjà (--force l'écrase)", output.display());
    }
    if output.file_name().is_some_and(|name| name == "oasys.hcl")
        && output.with_extension("yaml").exists()
    {
        return Err(ConfigError::MixedManifestFormats.into());
    }
    Ok(())
}

fn import(file: &Path, request: &Request) -> Result<(String, Report)> {
    let raw = std::fs::read_to_string(file)?;
    let mut value: Value = serde_yaml_ng::from_str(&raw).context("YAML invalide")?;
    value.apply_merge().context("clé << invalide")?;
    let dotenv = request.compose.join(".env");
    let variables = if dotenv.is_file() {
        read_env_file(&dotenv)?
    } else {
        Variables::new()
    };
    let (draft, mut report) = translate::translate(&value, &variables, request)?;
    if let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) {
        for extension in ["yaml", "yml"] {
            let name = format!("{stem}.override.{extension}");
            if request.compose.join(&name).is_file() {
                let text =
                    "Compose le lit aussi, pas l'import ; `docker compose config` les réunit";
                report.add(Kind::Todo, &name, text);
            }
        }
    }
    let hcl = draft.to_hcl();
    let manifest = Manifest::from_hcl(&hcl)?;
    manifest.validate()?;
    Ok((hcl, report))
}
