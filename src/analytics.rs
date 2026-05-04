// src/analytics.rs
//
// Basic Detection Analytics Layer
//
// Runs over normalized records and flags anomalous behaviors.
// This is the detection engineering layer — the part Dragos actually cares about.
//
// Detections implemented:
//   1. Unauthorized write      — write FC from a source that has only issued reads
//   2. Device reconnaissance   — FC 0x2B Read Device Identification
//   3. Unit ID scanning        — source iterating through multiple unit IDs
//   4. High exception rate     — server returning exceptions above threshold
//   5. New source to PLC       — source IP not seen before on port 502
//   6. Register range anomaly  — read/write outside of previously observed range

use crate::normalize::{Direction, NormalizedRecord};
use std::collections::{HashMap, HashSet};

/// A detection finding tied to a specific record.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_name:   &'static str,
    pub description: String,
    pub severity:    Severity,
    /// Index into the records slice that triggered this finding
    pub record_idx:  usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Low    => write!(f, "LOW"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::High   => write!(f, "HIGH"),
        }
    }
}

/// Summary statistics for --stats output.
#[derive(Debug, Default)]
pub struct PcapStats {
    pub total_frames:     usize,
    pub request_frames:   usize,
    pub response_frames:  usize,
    pub exception_frames: usize,
    pub write_frames:     usize,
    pub recon_frames:     usize,
    pub unknown_fc_frames:usize,
    pub fc_counts:        HashMap<u8, usize>,
    pub unique_src_ips:   HashSet<String>,
    pub unique_unit_ids:  HashSet<u8>,
    pub findings:         usize,
}

impl PcapStats {
    pub fn exception_rate(&self) -> f64 {
        if self.total_frames == 0 { return 0.0; }
        (self.exception_frames as f64 / self.total_frames as f64) * 100.0
    }

    pub fn print(&self) {
        println!("\n{}", "=".repeat(60));
        println!("  PCAP ANALYSIS SUMMARY");
        println!("{}", "=".repeat(60));
        println!("  Total frames processed : {}", self.total_frames);
        println!("  Requests               : {}", self.request_frames);
        println!("  Responses              : {}", self.response_frames);
        println!("  Exception frames       : {} ({:.1}%)",
            self.exception_frames, self.exception_rate());
        println!("  Write operations       : {}", self.write_frames);
        println!("  Recon (FC 0x2B)        : {}", self.recon_frames);
        println!("  Unknown function codes : {}", self.unknown_fc_frames);
        println!("  Unique source IPs      : {}", self.unique_src_ips.len());
        println!("  Unique unit IDs        : {}", self.unique_unit_ids.len());

        if !self.fc_counts.is_empty() {
            println!("\n  Function Code Breakdown:");
            let mut fcs: Vec<(&u8, &usize)> = self.fc_counts.iter().collect();
            fcs.sort_by(|a, b| b.1.cmp(a.1));
            for (fc, count) in fcs {
                println!("    FC 0x{:02X}  {:>6} frames", fc, count);
            }
        }

        println!("\n  Detection Findings     : {}", self.findings);
        println!("{}", "=".repeat(60));
    }
}

/// Run all detection rules over a slice of normalized records.
/// Returns a list of findings and a stats summary.
pub fn analyze(records: &[NormalizedRecord]) -> (Vec<Finding>, PcapStats) {
    let mut findings = Vec::new();
    let mut stats    = PcapStats::default();

    // State tracked across records for behavioral detections
    // src_ip -> set of FCs used (to detect write-after-read-only)
    let mut src_fc_map:      HashMap<String, HashSet<u8>> = HashMap::new();
    // src_ip -> set of unit IDs seen (to detect unit ID scanning)
    let mut src_uid_map:     HashMap<String, HashSet<u8>> = HashMap::new();
    // src_ip -> total frames (for baseline tracking)
    let mut src_frame_count: HashMap<String, usize>        = HashMap::new();
    // Known source IPs seen before (to detect new sources)
    let mut known_sources:   HashSet<String>               = HashSet::new();
    // Per-source exception counts
    let mut src_exc_count:   HashMap<String, usize>        = HashMap::new();
    // src_ip -> observed register address ranges (min, max)
    let mut src_reg_range:   HashMap<String, (u16, u16)>   = HashMap::new();

    for (idx, rec) in records.iter().enumerate() {
        // ---- Stats accumulation ----
        stats.total_frames += 1;
        stats.unique_src_ips.insert(rec.src_ip.clone());
        stats.unique_unit_ids.insert(rec.unit_id);
        *stats.fc_counts.entry(rec.function_code).or_insert(0) += 1;

        match rec.direction {
            Direction::Request  => stats.request_frames  += 1,
            Direction::Response => stats.response_frames += 1,
            Direction::Unknown  => {}
        }
        if rec.is_exception  { stats.exception_frames  += 1; }
        if rec.is_write      { stats.write_frames       += 1; }
        if rec.is_recon      { stats.recon_frames       += 1; }
        if rec.raw_fc.is_some() { stats.unknown_fc_frames += 1; }

        // Only run behavioral detections on requests
        if rec.direction != Direction::Request { continue; }

        let src = &rec.src_ip;

        // ---- Rule 1: New source IP communicating with Modbus devices ----
        if !known_sources.contains(src) {
            known_sources.insert(src.clone());
            // Only flag if we've seen other sources — first source is baseline
            if known_sources.len() > 1 {
                findings.push(Finding {
                    rule_name:   "NEW_MODBUS_SOURCE",
                    description: format!(
                        "New source IP {} initiated Modbus communication (unit_id={})",
                        src, rec.unit_id
                    ),
                    severity:    Severity::Medium,
                    record_idx:  idx,
                });
            }
        }

        // ---- Rule 2: Device reconnaissance (FC 0x2B) ----
        if rec.is_recon {
            findings.push(Finding {
                rule_name:   "MODBUS_RECON",
                description: format!(
                    "FC 0x2B Read Device Identification from {} to unit_id={} — \
                     possible device fingerprinting",
                    src, rec.unit_id
                ),
                severity:    Severity::High,
                record_idx:  idx,
            });
        }

        // ---- Rule 3: Write from previously read-only source ----
        let fc_set = src_fc_map.entry(src.clone()).or_default();
        let had_only_reads = !fc_set.is_empty()
            && fc_set.iter().all(|&fc| fc <= 0x04); // only read FCs seen so far
        fc_set.insert(rec.function_code);

        if rec.is_write && had_only_reads {
            findings.push(Finding {
                rule_name:   "WRITE_FROM_READ_ONLY_SOURCE",
                description: format!(
                    "Source {} issued write (FC 0x{:02X}) after only issuing reads — \
                     unexpected behavior change",
                    src, rec.function_code
                ),
                severity:    Severity::High,
                record_idx:  idx,
            });
        }

        // ---- Rule 4: Unit ID scanning (source iterating through many unit IDs) ----
        let uid_set = src_uid_map.entry(src.clone()).or_default();
        uid_set.insert(rec.unit_id);
        if uid_set.len() > 5 {
            // Only fire once when threshold is first crossed
            if uid_set.len() == 6 {
                findings.push(Finding {
                    rule_name:   "UNIT_ID_SCANNING",
                    description: format!(
                        "Source {} has communicated with {} distinct unit IDs — \
                         possible Modbus device scanning",
                        src, uid_set.len()
                    ),
                    severity:    Severity::High,
                    record_idx:  idx,
                });
            }
        }

        // ---- Rule 5: Register range anomaly ----
        // Flag if a source accesses register addresses outside previously
        // observed range by more than 20% — potential register enumeration
        if let Some(addr) = rec.register_address {
            let entry = src_reg_range.entry(src.clone()).or_insert((addr, addr));
            let (min, max) = *entry;
            let range = (max - min) as u32;

            // Only flag if we have an established range (>10 frames from source)
            let frame_count = src_frame_count.get(src).copied().unwrap_or(0);
            if frame_count > 10 && range > 0 {
                let low_threshold  = min.saturating_sub((range / 5) as u16);
                let high_threshold = max.saturating_add((range / 5) as u16);
                if addr < low_threshold || addr > high_threshold {
                    findings.push(Finding {
                        rule_name:   "REGISTER_RANGE_ANOMALY",
                        description: format!(
                            "Source {} accessed register address {} outside established \
                             range [{}-{}]",
                            src, addr, min, max
                        ),
                        severity:    Severity::Medium,
                        record_idx:  idx,
                    });
                }
            }

            // Update observed range
            *entry = (min.min(addr), max.max(addr));
        }

        // Track exception rate per source
        if rec.is_exception {
            *src_exc_count.entry(src.clone()).or_insert(0) += 1;
        }

        *src_frame_count.entry(src.clone()).or_insert(0) += 1;
    }

    // ---- Rule 6: High exception rate per source (post-pass) ----
    for (src, exc_count) in &src_exc_count {
        let total = src_frame_count.get(src).copied().unwrap_or(1);
        let rate  = *exc_count as f64 / total as f64;
        if rate > 0.15 && total > 10 {
            findings.push(Finding {
                rule_name:   "HIGH_EXCEPTION_RATE",
                description: format!(
                    "Source {} has {:.0}% exception rate ({}/{} frames) — \
                     possible scanning or invalid commands",
                    src, rate * 100.0, exc_count, total
                ),
                severity:    Severity::Medium,
                record_idx:  0, // post-pass, no specific frame
            });
        }
    }

    stats.findings = findings.len();
    (findings, stats)
}