//! Keeps the rest of the network away from the applications that run on the Mac.
//!
//! Many listen on every address, as they have to in a machine, and the sandbox of macOS cannot tell
//! who connects. But a connection goes to whoever listens on its very address first: the supervisor
//! takes the ports of the application on every address of the Mac but the loopback, and hangs up.

use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener};
use std::time::Duration;
use tokio::task::{AbortHandle, JoinSet};

pub struct Shield {
    ports: BTreeSet<u16>,
    /// Address where the supervisor lets machines in.
    open: Ipv4Addr,
    held: BTreeMap<SocketAddr, AbortHandle>,
    /// Closes the ports when it is dropped.
    tasks: JoinSet<()>,
}

/// Addresses of the Mac that something else than itself may reach.
fn exposed() -> Result<Vec<SocketAddr>> {
    let mut list = std::ptr::null_mut();
    // SAFETY: the function fills the pointer, which is only read once it says it did.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(std::io::Error::last_os_error()).context("adresses du Mac");
    }
    let mut addresses = Vec::new();
    let mut next = list;
    // SAFETY: the list ends with a null pointer, and each address has the structure its family says.
    unsafe {
        while let Some(interface) = next.as_ref() {
            next = interface.ifa_next;
            let Some(address) = interface.ifa_addr.as_ref() else {
                continue;
            };
            match i32::from(address.sa_family) {
                libc::AF_INET => {
                    let address = &*interface.ifa_addr.cast::<libc::sockaddr_in>();
                    let ip = Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr));
                    addresses.push(SocketAddr::from(SocketAddrV4::new(ip, 0)));
                }
                libc::AF_INET6 => {
                    let address = &*interface.ifa_addr.cast::<libc::sockaddr_in6>();
                    let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
                    let scope = address.sin6_scope_id;
                    addresses.push(SocketAddr::from(SocketAddrV6::new(ip, 0, 0, scope)));
                }
                _ => {}
            }
        }
        libc::freeifaddrs(list);
    }
    addresses.retain(|address| !address.ip().is_loopback());
    Ok(addresses)
}

/// Accepts what comes, and closes it at once.
async fn refuse(listener: tokio::net::TcpListener) {
    loop {
        if listener.accept().await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Shield {
    /// Must be called from within a Tokio runtime, before the application starts.
    pub fn raise(ports: impl IntoIterator<Item = u16>, open: Ipv4Addr) -> Result<Self> {
        let mut shield = Self {
            ports: ports.into_iter().collect(),
            open,
            held: BTreeMap::new(),
            tasks: JoinSet::new(),
        };
        shield.follow()?;
        Ok(shield)
    }

    /// Covers the addresses the Mac has got since, on another Wi-Fi network for instance.
    pub fn follow(&mut self) -> Result<()> {
        let mut wanted = BTreeSet::new();
        for address in exposed()? {
            if address.ip() == IpAddr::V4(self.open) {
                continue;
            }
            for port in &self.ports {
                let mut address = address;
                address.set_port(*port);
                wanted.insert(address);
            }
        }
        self.held.retain(|address, task| {
            let kept = wanted.contains(address);
            if !kept {
                task.abort();
            }
            kept
        });
        for address in wanted {
            if self.held.contains_key(&address) {
                continue;
            }
            let listener = match TcpListener::bind(address) {
                Ok(listener) => listener,
                // Gone meanwhile, or not usable yet: the next time will tell.
                Err(error) if error.kind() == ErrorKind::AddrNotAvailable => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("{address} : impossible d'en fermer l'accès au réseau")
                    });
                }
            };
            listener.set_nonblocking(true)?;
            let listener = tokio::net::TcpListener::from_std(listener)?;
            let task = self.tasks.spawn(refuse(listener));
            self.held.insert(address, task);
        }
        // Those that were aborted.
        while self.tasks.try_join_next().is_some() {}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// What an application that listens on every address answers at each of these.
    async fn answers(everywhere: IpAddr) {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let _shield = Shield::raise([port], Ipv4Addr::UNSPECIFIED).unwrap();
        let server = tokio::net::TcpListener::bind((everywhere, port))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = server.accept().await {
                let _ = stream.write_all(b"hello").await;
            }
        });
        let ask = async |mut address: SocketAddr| {
            address.set_port(port);
            let mut answer = Vec::new();
            if let Ok(mut stream) = TcpStream::connect(address).await {
                let _ = stream.read_to_end(&mut answer).await;
            }
            answer
        };
        assert_eq!(ask((Ipv4Addr::LOCALHOST, 0).into()).await, b"hello");
        for address in exposed().unwrap() {
            let limit = Duration::from_secs(2);
            // An address that nothing can reach is as good as closed.
            let answer = tokio::time::timeout(limit, ask(address)).await;
            assert!(answer.unwrap_or_default().is_empty(), "{address}");
        }
    }

    #[tokio::test]
    async fn only_the_mac_reaches_an_application_that_listens_everywhere() {
        tokio::join!(
            answers(Ipv4Addr::UNSPECIFIED.into()),
            answers(Ipv6Addr::UNSPECIFIED.into())
        );
    }
}
