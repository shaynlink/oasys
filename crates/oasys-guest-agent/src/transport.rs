//! Transports de l'agent : vsock (invité macOS de Virtualization.framework) et TCP + mTLS
//! (invité Windows de QEMU, sans vsock côté hôte macOS).

use std::path::Path;
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

/// Configuration mTLS : `agent.crt`/`agent.key` (serveur) et `ca.crt` (client vmd), écrits par
/// oasys-vmd sur le disque de configuration de la VM.
pub fn tls_config(dir: &Path) -> std::io::Result<ServerTlsConfig> {
    let read = |name: &str| std::fs::read(dir.join(name));
    Ok(ServerTlsConfig::new()
        .identity(Identity::from_pem(read("agent.crt")?, read("agent.key")?))
        .client_ca_root(Certificate::from_pem(read("ca.crt")?)))
}

#[cfg(target_os = "macos")]
pub mod vsock {
    use std::os::fd::{FromRawFd, OwnedFd};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;

    /// Écoute vsock (CID quelconque) sur `port`.
    pub fn listen(port: u32) -> std::io::Result<OwnedFd> {
        // SAFETY: création d'un socket ; le descripteur est aussitôt confié à OwnedFd.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: descripteur valide, possédé désormais par OwnedFd.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = libc::sockaddr_vm {
            svm_len: std::mem::size_of::<libc::sockaddr_vm>() as u8,
            svm_family: libc::AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: libc::VMADDR_CID_ANY,
        };
        use std::os::fd::AsRawFd;
        // SAFETY: adresse sockaddr_vm complète, taille exacte transmise.
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_vm).cast(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        // SAFETY: socket lié, file d'attente de 128 connexions.
        if bound < 0 || unsafe { libc::listen(socket.as_raw_fd(), 128) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(socket)
    }

    /// Connexions acceptées, exposées comme des flux tokio. Un socket vsock connecté se lit et
    /// s'écrit comme un socket Unix de type flux ; `UnixStream` sert ici d'enveloppe d'E/S
    /// (ses accesseurs d'adresse, propres à AF_UNIX, ne sont pas utilisés par tonic au-delà
    /// d'un `ok()`).
    pub fn incoming(socket: OwnedFd) -> ReceiverStream<std::io::Result<tokio::net::UnixStream>> {
        let (sender, receiver) = mpsc::channel(16);
        std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            loop {
                // SAFETY: accept bloquant sur un socket en écoute valide.
                let fd = unsafe {
                    libc::accept(
                        socket.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                let stream = if fd < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    // SAFETY: descripteur de connexion fraîchement accepté, possédé par le flux.
                    let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
                    std_stream
                        .set_nonblocking(true)
                        .and_then(|()| tokio::net::UnixStream::from_std(std_stream))
                };
                if sender.blocking_send(stream).is_err() {
                    break;
                }
            }
        });
        ReceiverStream::new(receiver)
    }
}
