// src/normalize.rs
//
// Normalization Layer
//
// Converts parsed Modbus TCP frames into flat, consistent NormalizedRecord
// structs suitable for:
//   - JSON output to stdout / Elasticsearch
//   - Detection rule evaluation
//   - Statistical analysis and baselining
//
// This is the "telemetry pipeline" layer — raw protocol → structured record.

use crate::parser::{
    ModbusTcpFrame,
    pdu::{ModbusPdu, ExceptionCode},
};
use serde::Serialize;
use std::net::Ipv4Addr;

/// Direction of the Modbus transaction relative to the master/slave roles.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Request,
    Response,
    Unknown,
}

/// A normalized, flat representation of a single Modbus TCP frame.
/// Designed for easy ingestion into Elasticsearch, Zeek logs, or
/// a detection rule engine.
#[derive(Debug, Clone, Serialize)]
pub struct NormalizedRecord {
    // ---- Network context ----
    /// Packet capture timestamp (Unix epoch, microseconds)
    pub timestamp_us:    i64,
    pub src_ip:          String,
    pub src_port:        u16,
    pub dst_ip:          String,
    pub dst_port:        u16,

    // ---- Modbus transport ----
    pub transaction_id:  u16,
    pub unit_id:         u8,
    pub direction:       Direction,

    // ---- PDU fields ----
    pub function_code:   u8,
    pub fc_name:         &'static str,

    // ---- Register/coil addressing (None for non-addressed PDUs) ----
    pub register_address: Option<u16>,
    pub register_count:   Option<u16>,

    // ---- Values (flattened for easy indexing) ----
    /// Register values as decimal strings — None if not a register PDU
    pub register_values:  Option<Vec<u16>>,

    // ---- Write flag — high detection value ----
    pub is_write:         bool,

    // ---- Exception fields ----
    pub is_exception:     bool,
    pub exception_code:   Option<u8>,
    pub exception_name:   Option<&'static str>,

    // ---- Reconnaissance indicator ----
    /// True for FC 0x2B Read Device Identification — fingerprinting
    pub is_recon:         bool,

    // ---- Raw function code for unknown PDUs ----
    pub raw_fc:           Option<u8>,
}

impl NormalizedRecord {
    /// Build a NormalizedRecord from a parsed frame and its network context.
    pub fn from_frame(
        frame:        &ModbusTcpFrame,
        timestamp_us: i64,
        src_ip:       Ipv4Addr,
        src_port:     u16,
        dst_ip:       Ipv4Addr,
        dst_port:     u16,
    ) -> Self {
        // Infer direction from port: source port 502 = response from server
        let direction = if src_port == 502 {
            Direction::Response
        } else if dst_port == 502 {
            Direction::Request
        } else {
            Direction::Unknown
        };

        let function_code = pdu_function_code(&frame.pdu);
        let fc_name       = frame.fc_name();
        let is_write      = frame.pdu.is_write();
        let is_exception  = frame.pdu.is_exception();
        let is_recon      = frame.pdu.is_recon();

        // Extract addressing and values from PDU variants
        let (register_address, register_count, register_values) =
            extract_register_info(&frame.pdu);

        // Extract exception details
        let (exception_code, exception_name) = extract_exception_info(&frame.pdu);

        // Raw FC for unknown PDUs
        let raw_fc = match &frame.pdu {
            ModbusPdu::Unknown { function_code, .. } => Some(*function_code),
            _ => None,
        };

        Self {
            timestamp_us,
            src_ip:     src_ip.to_string(),
            src_port,
            dst_ip:     dst_ip.to_string(),
            dst_port,
            transaction_id:  frame.header.transaction_id,
            unit_id:         frame.header.unit_id,
            direction,
            function_code,
            fc_name,
            register_address,
            register_count,
            register_values,
            is_write,
            is_exception,
            exception_code,
            exception_name,
            is_recon,
            raw_fc,
        }
    }
}

/// Extract the numeric function code from a PDU variant.
fn pdu_function_code(pdu: &ModbusPdu) -> u8 {
    match pdu {
        ModbusPdu::ReadCoilsReq(_)                    => 0x01,
        ModbusPdu::ReadDiscreteInputsReq(_)           => 0x02,
        ModbusPdu::ReadHoldingRegistersReq(_)         => 0x03,
        ModbusPdu::ReadInputRegistersReq(_)           => 0x04,
        ModbusPdu::WriteSingleCoilReq(_)              => 0x05,
        ModbusPdu::WriteSingleRegisterReq(_)          => 0x06,
        ModbusPdu::WriteMultipleCoilsReq(_)           => 0x0F,
        ModbusPdu::WriteMultipleRegistersReq(_)       => 0x10,
        ModbusPdu::ReadWriteMultipleRegistersReq(_)   => 0x17,
        ModbusPdu::ReadDeviceIdReq(_)                 => 0x2B,
        ModbusPdu::ReadCoilsResp(_)                   => 0x01,
        ModbusPdu::ReadRegistersResp(_)               => 0x03,
        ModbusPdu::WriteSingleCoilResp(_)             => 0x05,
        ModbusPdu::WriteSingleRegisterResp(_)         => 0x06,
        ModbusPdu::WriteMultipleResp(_)               => 0x10,
        ModbusPdu::Exception(e)                       => e.function_code | 0x80,
        ModbusPdu::Unknown { function_code, .. }      => *function_code,
    }
}

/// Extract register addressing and values from relevant PDU variants.
/// Returns (address, count, values).
fn extract_register_info(pdu: &ModbusPdu)
    -> (Option<u16>, Option<u16>, Option<Vec<u16>>)
{
    match pdu {
        ModbusPdu::ReadHoldingRegistersReq(r) =>
            (Some(r.starting_address), Some(r.quantity), None),

        ModbusPdu::ReadInputRegistersReq(r) =>
            (Some(r.starting_address), Some(r.quantity), None),

        ModbusPdu::ReadCoilsReq(r) =>
            (Some(r.starting_address), Some(r.quantity), None),

        ModbusPdu::WriteSingleRegisterReq(r) =>
            (Some(r.register_address), Some(1), Some(vec![r.value])),

        ModbusPdu::WriteSingleCoilReq(r) =>
            (Some(r.output_address), Some(1), Some(vec![r.value])),

        ModbusPdu::WriteMultipleRegistersReq(r) =>
            (Some(r.starting_address), Some(r.quantity), Some(r.values.clone())),

        ModbusPdu::WriteMultipleCoilsReq(r) =>
            (Some(r.starting_address), Some(r.quantity), None),

        ModbusPdu::ReadRegistersResp(r) =>
            (None, Some(r.registers.len() as u16), Some(r.registers.clone())),

        ModbusPdu::WriteMultipleResp(r) =>
            (Some(r.starting_address), Some(r.quantity), None),

        ModbusPdu::WriteSingleRegisterResp(r) =>
            (Some(r.register_address), Some(1), Some(vec![r.value])),

        _ => (None, None, None),
    }
}

/// Extract exception code and name from exception PDU variants.
fn extract_exception_info(pdu: &ModbusPdu) -> (Option<u8>, Option<&'static str>) {
    match pdu {
        ModbusPdu::Exception(e) => {
            let code = match &e.exception_code {
                ExceptionCode::IllegalFunction        => 0x01u8,
                ExceptionCode::IllegalDataAddress     => 0x02,
                ExceptionCode::IllegalDataValue       => 0x03,
                ExceptionCode::ServerDeviceFailure    => 0x04,
                ExceptionCode::Acknowledge            => 0x05,
                ExceptionCode::ServerDeviceBusy       => 0x06,
                ExceptionCode::MemoryParityError      => 0x08,
                ExceptionCode::GatewayPathUnavailable => 0x0A,
                ExceptionCode::GatewayTargetFailed    => 0x0B,
                ExceptionCode::Unknown(v)             => *v,
            };
            let name = exception_name(&e.exception_code);
            (Some(code), Some(name))
        }
        _ => (None, None),
    }
}

fn exception_name(code: &ExceptionCode) -> &'static str {
    match code {
        ExceptionCode::IllegalFunction        => "ILLEGAL_FUNCTION",
        ExceptionCode::IllegalDataAddress     => "ILLEGAL_DATA_ADDRESS",
        ExceptionCode::IllegalDataValue       => "ILLEGAL_DATA_VALUE",
        ExceptionCode::ServerDeviceFailure    => "SERVER_DEVICE_FAILURE",
        ExceptionCode::Acknowledge            => "ACKNOWLEDGE",
        ExceptionCode::ServerDeviceBusy       => "SERVER_DEVICE_BUSY",
        ExceptionCode::MemoryParityError      => "MEMORY_PARITY_ERROR",
        ExceptionCode::GatewayPathUnavailable => "GATEWAY_PATH_UNAVAILABLE",
        ExceptionCode::GatewayTargetFailed    => "GATEWAY_TARGET_FAILED",
        ExceptionCode::Unknown(_)             => "UNKNOWN_EXCEPTION",
    }
}