//! Async syslog collectors (UDP and TCP) that feed `RawLog` into a bounded channel.

use std::net::SocketAddr;

use pantau_core::RawLog;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::{self, error::TrySendError};
use tracing::{debug, info, warn};

const MAX_UDP_PACKET: usize = 65_507;

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("failed to bind {proto} collector on {addr}: {source}")]
    Bind {
        proto: &'static str,
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

/// Runs a UDP syslog listener until the channel closes.
pub async fn run_udp(addr: SocketAddr, tx: mpsc::Sender<RawLog>) -> Result<(), CollectorError> {
    let socket = UdpSocket::bind(addr).await.map_err(|source| CollectorError::Bind {
        proto: "UDP",
        addr,
        source,
    })?;
    info!(%addr, "syslog UDP collector listening");

    let mut buf = vec![0u8; MAX_UDP_PACKET];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((len, peer)) => {
                let text = String::from_utf8_lossy(&buf[..len]);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if !try_enqueue(&tx, RawLog::new(Some(peer.ip()), trimmed)) {
                        return Ok(());
                    }
                }
            }
            Err(err) => {
                warn!(%err, "syslog UDP receive error");
            }
        }
    }
}

/// Runs a newline-delimited TCP syslog listener until the channel closes.
pub async fn run_tcp(addr: SocketAddr, tx: mpsc::Sender<RawLog>) -> Result<(), CollectorError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| CollectorError::Bind {
            proto: "TCP",
            addr,
            source,
        })?;
    info!(%addr, "syslog TCP collector listening");

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let tx = tx.clone();
                debug!(%peer, "syslog TCP client connected");
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) => break,
                            Ok(_) => {
                                let trimmed = line.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                if !try_enqueue(&tx, RawLog::new(Some(peer.ip()), trimmed)) {
                                    break;
                                }
                            }
                            Err(err) => {
                                debug!(%peer, %err, "syslog TCP read ended");
                                break;
                            }
                        }
                    }
                });
            }
            Err(err) => {
                warn!(%err, "syslog TCP accept error");
            }
        }
    }
}

fn try_enqueue(tx: &mpsc::Sender<RawLog>, raw: RawLog) -> bool {
    match tx.try_send(raw) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            warn!("ingestion queue full, dropping log line");
            true
        }
        Err(TrySendError::Closed(_)) => false,
    }
}
