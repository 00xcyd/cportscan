//! Standalone scanner used for the C-vs-Rust benchmark.
//!
//! The legacy C tool is interactive and prints every port it touches. This CLI
//! keeps the same connect semantics (AF_INET connect, per-port timeout, open
//! ports only by default) but adds a worker limit so large ranges finish in a
//! predictable amount of time. `--all` reproduces the C tool's per-port output.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;
use cportscan::scanner::{scan_ports, ScanOptions};
use serde::Serialize;

#[derive(Parser, Debug)]
#[command(
    name = "cpscan",
    version,
    about = "Concurrent TCP connect scanner (Rust rebuild of cpscan.c)"
)]
struct Args {
    /// Hostname or IP address to scan.
    host: String,

    /// First port (inclusive).
    #[arg(short = 's', long, default_value_t = 1)]
    start: u16,

    /// Last port (inclusive).
    #[arg(short = 'e', long, default_value_t = 65535)]
    end: u16,

    /// Per-port connect timeout in milliseconds.
    #[arg(short = 't', long, default_value_t = 300)]
    timeout_ms: u64,

    /// Maximum concurrent connects.
    #[arg(short = 'c', long, default_value_t = 500)]
    concurrency: usize,

    /// Print every port, not only the open ones.
    #[arg(long)]
    all: bool,

    /// Emit one JSON object instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReport {
    host: String,
    resolved: String,
    start_port: u16,
    end_port: u16,
    scanned: usize,
    open_ports: Vec<u16>,
    elapsed_seconds: f64,
    timeout_ms: u64,
    concurrency: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    if args.start > args.end {
        eprintln!(
            "error: start port {} is greater than end port {}",
            args.start, args.end
        );
        return ExitCode::from(2);
    }
    if args.concurrency == 0 {
        eprintln!("error: concurrency must be at least 1");
        return ExitCode::from(2);
    }

    let options = ScanOptions {
        host: args.host.clone(),
        start_port: args.start,
        end_port: args.end,
        timeout: Duration::from_millis(args.timeout_ms),
        concurrency: args.concurrency,
    };

    let resolved = match cportscan::scanner::resolve(&args.host).await {
        Ok(ip) => ip,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let started = Instant::now();
    let results = match scan_ports(&options).await {
        Ok(results) => results,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    let elapsed = started.elapsed();

    let open_ports: Vec<u16> = results
        .iter()
        .filter(|result| result.open)
        .map(|result| result.port)
        .collect();

    if args.json {
        let report = JsonReport {
            host: args.host,
            resolved: resolved.to_string(),
            start_port: args.start,
            end_port: args.end,
            scanned: results.len(),
            open_ports,
            elapsed_seconds: elapsed.as_secs_f64(),
            timeout_ms: args.timeout_ms,
            concurrency: args.concurrency,
        };
        println!(
            "{}",
            serde_json::to_string(&report).expect("serialize report")
        );
    } else {
        if args.all {
            for result in &results {
                println!(
                    "port {:5} {}",
                    result.port,
                    if result.open { "open" } else { "closed" }
                );
            }
        } else {
            for port in &open_ports {
                println!("port {port:5} open");
            }
        }
        println!(
            "{} open / {} scanned in {:.3}s ({} workers, {}ms timeout)",
            open_ports.len(),
            results.len(),
            elapsed.as_secs_f64(),
            args.concurrency,
            args.timeout_ms
        );
    }

    ExitCode::SUCCESS
}
