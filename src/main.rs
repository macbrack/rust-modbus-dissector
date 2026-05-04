// src/main.rs
//
// Modbus TCP Dissector & Analytics Pipeline
//
// Usage:
//   modbus-dissector --pcap traffic.pcap              # JSON output to stdout
//   modbus-dissector --pcap traffic.pcap --stats      # print summary stats
//   modbus-dissector --pcap traffic.pcap --findings   # print detection findings only
//   modbus-dissector --pcap traffic.pcap --stats --findings --out records.json

mod parser;
mod normalize;
mod analytics;

use analytics::analyze;
use clap::Parser;
use normalize::NormalizedRecord;
use parser::parse_modbus_tcp_frame;
use pnet::packet::{
    ethernet::{EthernetPacket, EtherTypes},
    ipv4::Ipv4Packet,
    ip::IpNextHeaderProtocols,
    tcp::TcpPacket,
    Packet,
};
use std::{
    fs::File,
    io::{BufWriter, Write},
    net::Ipv4Addr,
};

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name    = "modbus-dissector",
    about   = "Modbus TCP dissector and detection analytics pipeline",
    version = "0.1.0"
)]
struct Args {
    /// Path to PCAP file
    #[arg(short, long)]
    pcap: String,

    /// Print summary statistics after processing
    #[arg(short, long, default_value_t = false)]
    stats: bool,

    /// Print detection findings
    #[arg(short, long, default_value_t = false)]
    findings: bool,

    /// Write JSON records to file instead of stdout
    #[arg(short, long)]
    out: Option<String>,

    /// Suppress JSON record output (useful with --stats only)
    #[arg(short, long, default_value_t = false)]
    quiet: bool,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    let args = Args::parse();

    eprintln!("[+] Opening PCAP: {}", args.pcap);

    let mut cap = match pcap::Capture::from_file(&args.pcap) {
        Ok(c)  => c,
        Err(e) => { eprintln!("[-] Failed to open PCAP: {}", e); std::process::exit(1); }
    };

    // BPF filter — only Modbus TCP (port 502)
    if let Err(e) = cap.filter("tcp port 502", true) {
        eprintln!("[!] BPF filter failed (continuing without): {}", e);
    }

    let mut records: Vec<NormalizedRecord> = Vec::new();
    let mut parse_errors = 0usize;
    let mut non_ipv4     = 0usize;

    while let Ok(packet) = cap.next_packet() {
        // Parse Ethernet frame
        let eth = match EthernetPacket::new(packet.data) {
            Some(e) => e,
            None    => { non_ipv4 += 1; continue; }
        };

        // Only handle IPv4
        if eth.get_ethertype() != EtherTypes::Ipv4 {
            non_ipv4 += 1;
            continue;
        }

        let ipv4 = match Ipv4Packet::new(eth.payload()) {
            Some(p) => p,
            None    => { parse_errors += 1; continue; }
        };

        // Only handle TCP
        if ipv4.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
            continue;
        }

        let tcp = match TcpPacket::new(ipv4.payload()) {
            Some(t) => t,
            None    => { parse_errors += 1; continue; }
        };

        let src_ip:   Ipv4Addr = ipv4.get_source();
        let dst_ip:   Ipv4Addr = ipv4.get_destination();
        let src_port: u16      = tcp.get_source();
        let dst_port: u16      = tcp.get_destination();

        // Infer response direction: frame from port 502 = server response
        let is_response = src_port == 502;

        let payload = tcp.payload();
        if payload.is_empty() { continue; }

        // Parse Modbus TCP frame(s) from TCP payload.
        // A single TCP segment may contain multiple Modbus frames.
        let mut remaining = payload;
        loop {
            if remaining.is_empty() { break; }

            match parse_modbus_tcp_frame(remaining, is_response) {
                Ok((rem, frame)) => {
                    // Packet timestamp from pcap header (seconds + microseconds)
                    let ts_us = packet.header.ts.tv_sec as i64 * 1_000_000
                        + packet.header.ts.tv_usec as i64;

                    let record = NormalizedRecord::from_frame(
                        &frame, ts_us, src_ip, src_port, dst_ip, dst_port,
                    );
                    records.push(record);
                    remaining = rem;
                }
                Err(_) => {
                    parse_errors += 1;
                    break; // Skip remainder of this TCP segment on parse failure
                }
            }
        }
    }

    eprintln!("[+] Parsed {} Modbus records ({} parse errors, {} non-IPv4 skipped)",
        records.len(), parse_errors, non_ipv4);

    // ---- Detection analytics ----
    let (findings, stats) = analyze(&records);

    // ---- Output: JSON records ----
    if !args.quiet {
        match &args.out {
            Some(path) => {
                // Write to file
                let file   = File::create(path).expect("failed to create output file");
                let mut w  = BufWriter::new(file);
                for rec in &records {
                    let line = serde_json::to_string(rec).unwrap_or_default();
                    writeln!(w, "{}", line).ok();
                }
                eprintln!("[+] Wrote {} JSON records to {}", records.len(), path);
            }
            None => {
                // Write to stdout — one JSON object per line (NDJSON)
                // Suitable for piping to Elasticsearch bulk ingest or jq
                for rec in &records {
                    println!("{}", serde_json::to_string(rec).unwrap_or_default());
                }
            }
        }
    }

    // ---- Output: Detection findings ----
    if args.findings {
        if findings.is_empty() {
            eprintln!("[+] No detection findings.");
        } else {
            eprintln!("\n[!] DETECTION FINDINGS ({}):", findings.len());
            for f in &findings {
                eprintln!("  [{}] {} — {}",
                    f.severity, f.rule_name, f.description);
            }
        }
    }

    // ---- Output: Stats ----
    if args.stats {
        stats.print();
    }
}