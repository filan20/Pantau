//! Async syslog collectors (UDP and TCP) that feed `RawLog` into a bounded channel.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pantau_core::RawLog;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

const MAX_UDP_PACKET: usize = 65_507;

/// Resource limits protecting the TCP syslog listener from OOM and connection floods.
#[derive(Debug, Clone, Copy)]
pub struct TcpLimits {
    /// Maximum length in bytes of a single newline-delimited syslog line.
    pub max_line_bytes: usize,
    /// Maximum concurrent TCP client connections accepted simultaneously.
    pub max_connections: usize,
    /// Maximum idle duration waiting for the next line before closing the connection.
    pub idle_timeout: Duration,
}

impl Default for TcpLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: 64 * 1024,
            max_connections: 256,
            idle_timeout: Duration::from_secs(300),
        }
    }
}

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
    run_udp_with_metrics(addr, tx, None).await
}

/// Runs a UDP syslog listener and optionally increments `dropped_counter` on queue saturation.
pub async fn run_udp_with_metrics(
    addr: SocketAddr,
    tx: mpsc::Sender<RawLog>,
    dropped_counter: Option<Arc<AtomicU64>>,
) -> Result<(), CollectorError> {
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
                    if !try_enqueue(&tx, RawLog::new(Some(peer.ip()), trimmed), dropped_counter.as_deref()) {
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

/// Runs a newline-delimited TCP syslog listener with default resource limits.
pub async fn run_tcp(addr: SocketAddr, tx: mpsc::Sender<RawLog>) -> Result<(), CollectorError> {
    run_tcp_with_limits(addr, tx, TcpLimits::default()).await
}

/// Runs a newline-delimited TCP syslog listener with bounded line length,
/// idle timeout, and concurrent connection limits.
pub async fn run_tcp_with_limits(
    addr: SocketAddr,
    tx: mpsc::Sender<RawLog>,
    limits: TcpLimits,
) -> Result<(), CollectorError> {
    run_tcp_with_limits_and_metrics(addr, tx, limits, None).await
}

/// Runs a newline-delimited TCP syslog listener with resource limits and an optional
/// queue-drop counter for Prometheus observability.
pub async fn run_tcp_with_limits_and_metrics(
    addr: SocketAddr,
    tx: mpsc::Sender<RawLog>,
    limits: TcpLimits,
    dropped_counter: Option<Arc<AtomicU64>>,
) -> Result<(), CollectorError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| CollectorError::Bind {
            proto: "TCP",
            addr,
            source,
        })?;
    let max_line_bytes = limits.max_line_bytes.max(1024);
    let max_connections = limits.max_connections.max(1);
    let idle_timeout = limits.idle_timeout.max(Duration::from_secs(5));
    let conn_sem = Arc::new(Semaphore::new(max_connections));

    info!(
        %addr,
        max_line_bytes,
        max_connections,
        idle_timeout_secs = idle_timeout.as_secs(),
        "syslog TCP collector listening"
    );

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    warn!(%peer, max_connections, "syslog TCP connection limit reached, dropping client");
                    drop(stream);
                    continue;
                };
                let tx = tx.clone();
                let dropped = dropped_counter.clone();
                debug!(%peer, "syslog TCP client connected");
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut reader = BufReader::new(stream);
                    let mut buf = Vec::with_capacity(1024);
                    loop {
                        buf.clear();
                        match tokio::time::timeout(
                            idle_timeout,
                            read_bounded_line(&mut reader, &mut buf, max_line_bytes),
                        )
                        .await
                        {
                            Ok(Ok(BoundedRead::Eof)) => break,
                            Ok(Ok(BoundedRead::Line)) => {
                                let text = String::from_utf8_lossy(&buf);
                                let trimmed = text.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                if !try_enqueue(&tx, RawLog::new(Some(peer.ip()), trimmed), dropped.as_deref()) {
                                    break;
                                }
                            }
                            Ok(Ok(BoundedRead::OverflowDiscarded)) => {
                                warn!(%peer, max_line_bytes, "syslog TCP line exceeded limit, discarding");
                            }
                            Ok(Err(err)) => {
                                debug!(%peer, %err, "syslog TCP read ended");
                                break;
                            }
                            Err(_) => {
                                debug!(%peer, "syslog TCP client idle timeout reached");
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

enum BoundedRead {
    Eof,
    Line,
    OverflowDiscarded,
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedRead> {
    let mut overflowing = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if overflowing {
                Ok(BoundedRead::OverflowDiscarded)
            } else if out.is_empty() {
                Ok(BoundedRead::Eof)
            } else {
                Ok(BoundedRead::Line)
            };
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            if !overflowing {
                if out.len() + chunk.len() <= max_bytes {
                    out.extend_from_slice(chunk);
                } else {
                    overflowing = true;
                    out.clear();
                }
            }
            let consumed = pos + 1;
            reader.consume(consumed);
            return Ok(if overflowing {
                BoundedRead::OverflowDiscarded
            } else {
                BoundedRead::Line
            });
        }

        let len = available.len();
        if !overflowing {
            if out.len() + len <= max_bytes {
                out.extend_from_slice(available);
            } else {
                overflowing = true;
                out.clear();
            }
        }
        reader.consume(len);
    }
}

fn try_enqueue(
    tx: &mpsc::Sender<RawLog>,
    raw: RawLog,
    dropped_counter: Option<&AtomicU64>,
) -> bool {
    match tx.try_send(raw) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            if let Some(counter) = dropped_counter {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            warn!("ingestion queue full, dropping log line");
            true
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn discards_oversized_tcp_line_and_keeps_serving_next_lines() {
        let mut cursor = BufReader::new(
            [vec![b'A'; 4096], b"\nvalid line\n".to_vec()]
                .concat()
                .leak() as &[u8],
        );
        let mut buf = Vec::new();
        let first = read_bounded_line(&mut cursor, &mut buf, 1024).await.unwrap();
        assert!(matches!(first, BoundedRead::OverflowDiscarded));

        buf.clear();
        let second = read_bounded_line(&mut cursor, &mut buf, 1024).await.unwrap();
        assert!(matches!(second, BoundedRead::Line));
        assert_eq!(String::from_utf8_lossy(&buf).trim(), "valid line");
    }

    #[tokio::test]
    async fn tcp_collector_enforces_line_limit_end_to_end() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let (tx, mut rx) = mpsc::channel(16);
        let limits = TcpLimits {
            max_line_bytes: 1024,
            max_connections: 4,
            idle_timeout: Duration::from_secs(10),
        };
        let handle = tokio::spawn(async move {
            let _ = run_tcp_with_limits(addr, tx, limits).await;
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let oversized = format!("{}\n", "X".repeat(2048));
        stream.write_all(oversized.as_bytes()).await.unwrap();
        stream
            .write_all(b"<38>Dec 22 09:00:00 web-01 sshd[1]: ok line\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(received.data.contains("ok line"));
        handle.abort();
    }
}
