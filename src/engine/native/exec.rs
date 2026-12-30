//! Commands run inside a machine, next to its application.

use super::machine::{APP, GUEST_ROOTFS};
use crate::services::random_secret;
use anyhow::{Result, bail};
use oasys_vmd_client::proto::{ExecChunk, ProcessSpec, exec_chunk::Kind};
use oasys_vmd_client::{ExecStream, VmdClient};
use std::convert::Infallible;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::Sender;

pub const BUFFER: usize = 64 * 1024;

/// Runs a command as root until it ends, and returns its exit code and standard error. Both streams
/// flow as they come: a dump never has to fit in memory.
pub async fn exec(
    vmd: &VmdClient,
    machine: &str,
    args: &[String],
    env: &[String],
    stdin: impl AsyncRead + Unpin,
    stdout: &mut (impl AsyncWrite + Unpin),
) -> Result<(i32, String)> {
    let process = ProcessSpec {
        vm_id: machine.into(),
        process_id: format!("exec-{}", random_secret(12)),
        container_id: APP.into(),
        rootfs_target: GUEST_ROOTFS.into(),
        args: args.to_vec(),
        env: env.to_vec(),
        cwd: "/".into(),
        ..Default::default()
    };
    let ExecStream { input, mut output } = vmd.exec(process, true).await?;
    let mut stderr = Vec::new();
    let collect = async {
        while let Some(chunk) = output.message().await? {
            match chunk.kind {
                Some(Kind::Stdout(data)) => stdout.write_all(&data).await?,
                Some(Kind::Stderr(data)) => stderr.extend(data),
                Some(Kind::Exit(exit)) => {
                    stdout.flush().await?;
                    return Ok(exit.exit_code);
                }
                _ => {}
            }
        }
        bail!("oasys-vmd a interrompu la commande");
    };
    let code = tokio::select! {
        code = collect => code?,
        error = feed(input, stdin) => match error? {},
    };
    Ok((code, String::from_utf8_lossy(&stderr).into_owned()))
}

/// Sends the input then closes it. Only a read error ends it: the command decides when it is over.
async fn feed(input: Sender<ExecChunk>, mut stdin: impl AsyncRead + Unpin) -> Result<Infallible> {
    let mut buffer = vec![0; BUFFER];
    loop {
        let read = stdin.read(&mut buffer).await?;
        let kind = if read == 0 {
            Kind::CloseStdin(true)
        } else {
            Kind::Stdin(buffer[..read].to_vec())
        };
        // A command that ended without reading everything is not an error.
        if input.send(ExecChunk { kind: Some(kind) }).await.is_err() || read == 0 {
            return std::future::pending().await;
        }
    }
}
