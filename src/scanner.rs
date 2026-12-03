//! Concurrent TCP connect scanner shared by the CLI and the web service.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures::StreamExt;
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

/// Everything the scanner needs for one run.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub host: String,
    pub start_port: u16,
    pub end_port: u16,
    pub timeout: Duration,
    pub concurrency: usize,
}

/// One port result. The web layer adds its own progress bookkeeping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortResult {
    pub port: u16,
    pub open: bool,
}

/// Resolve a hostname or IP literal to one address. Prefer IPv4 because the
/// original C scanner only speaks AF_INET, and a mixed localhost should not
/// silently switch families between the two implementations.
pub async fn resolve(host: &str) -> Result<IpAddr, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("empty host".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }

    let addrs: Vec<SocketAddr> = lookup_host((host, 0))
        .await
        .map_err(|err| format!("unable to resolve {host}: {err}"))?
        .collect();
    addrs
        .iter()
        .find(|addr| addr.is_ipv4())
        .or_else(|| addrs.first())
        .map(|addr| addr.ip())
        .ok_or_else(|| format!("no addresses for {host}"))
}

/// Connect to one port. A refused connection and a timeout both mean closed.
pub async fn scan_port(ip: IpAddr, port: u16, wait: Duration) -> bool {
    matches!(
        timeout(wait, TcpStream::connect(SocketAddr::new(ip, port))).await,
        Ok(Ok(_stream))
    )
}

/// Scan an inclusive range concurrently and return results sorted by port.
pub async fn scan_ports(options: &ScanOptions) -> Result<Vec<PortResult>, String> {
    if options.start_port > options.end_port {
        return Err("start port is greater than end port".into());
    }
    let ip = resolve(&options.host).await?;
    let concurrency = options.concurrency.max(1);
    let ports: Vec<u16> = (options.start_port..=options.end_port).collect();

    let mut results: Vec<PortResult> = futures::stream::iter(ports)
        .map(|port| async move {
            PortResult {
                port,
                open: scan_port(ip, port, options.timeout).await,
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;
    results.sort_unstable_by_key(|result| result.port);
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn finds_a_listening_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip = resolve("127.0.0.1").await.unwrap();
        assert!(scan_port(ip, port, Duration::from_millis(300)).await);
        drop(listener);
    }

    #[tokio::test]
    async fn rejects_a_bad_range() {
        let options = ScanOptions {
            host: "127.0.0.1".into(),
            start_port: 10,
            end_port: 1,
            timeout: Duration::from_millis(10),
            concurrency: 4,
        };
        assert!(scan_ports(&options).await.is_err());
    }
}
