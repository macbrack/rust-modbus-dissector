// src/parser/mod.rs
//
// Top-level Modbus TCP frame parser.
// Combines MBAP header parsing with PDU parsing into a single frame type.

pub mod mbap;
pub mod pdu;

use mbap::{parse_mbap, MbapHeader};
use nom::{bytes::complete::take, IResult};
use pdu::{parse_pdu, ModbusPdu};

/// A fully parsed Modbus TCP frame.
#[derive(Debug, Clone)]
pub struct ModbusTcpFrame {
    pub header: MbapHeader,
    pub pdu:    ModbusPdu,
}

impl ModbusTcpFrame {
    /// Convenience: function code name from PDU
    pub fn fc_name(&self) -> &'static str {
        self.pdu.fc_name()
    }

    /// Convenience: unit ID from header
    pub fn unit_id(&self) -> u8 {
        self.header.unit_id
    }

    /// Convenience: transaction ID from header
    pub fn transaction_id(&self) -> u16 {
        self.header.transaction_id
    }
}

/// Parse a complete Modbus TCP frame from a byte slice.
///
/// Direction hint: pass true for is_response when the frame is from
/// server→client (i.e. source port 502 or dest port != 502).
/// This disambiguates PDUs where request and response share a function code.
pub fn parse_modbus_tcp_frame(
    i: &[u8],
    is_response: bool,
) -> IResult<&[u8], ModbusTcpFrame> {
    // Parse the 7-byte MBAP header
    let (i, header) = parse_mbap(i)?;

    // The length field tells us how many bytes the PDU occupies.
    // pdu_len = header.length - 1 (unit_id byte already consumed in header)
    let pdu_len = header.pdu_len();

    // Take exactly pdu_len bytes for the PDU — prevents over-reading
    // in streams where multiple frames are concatenated
    let (i, pdu_bytes) = take(pdu_len)(i)?;

    // Parse the PDU from the bounded slice
    let (_, pdu) = parse_pdu(pdu_bytes, is_response)?;

    Ok((i, ModbusTcpFrame { header, pdu }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Complete Modbus TCP frame: read 3 holding registers
    /// MBAP: TID=1, PID=0, LEN=6, UID=1
    /// PDU:  FC=0x03, Start=0x006B, Qty=0x0003
    const FULL_FRAME_REQUEST: &[u8] = &[
        0x00, 0x01,  // transaction_id
        0x00, 0x00,  // protocol_id
        0x00, 0x06,  // length (6 bytes follow: uid + fc + 4 data bytes)
        0x01,        // unit_id
        0x03,        // function_code: read holding registers
        0x00, 0x6B,  // starting_address: 107
        0x00, 0x03,  // quantity: 3
    ];

    #[test]
    fn parse_full_frame() {
        let (rem, frame) = parse_modbus_tcp_frame(FULL_FRAME_REQUEST, false)
            .expect("should parse complete frame");
        assert!(rem.is_empty());
        assert_eq!(frame.transaction_id(), 1);
        assert_eq!(frame.unit_id(), 1);
        assert_eq!(frame.fc_name(), "READ_HOLDING_REGISTERS");
    }

    #[test]
    fn parse_two_consecutive_frames() {
        // Two frames back to back — simulates TCP stream parsing
        let mut stream = FULL_FRAME_REQUEST.to_vec();
        stream.extend_from_slice(FULL_FRAME_REQUEST);

        let (rem, _frame1) = parse_modbus_tcp_frame(&stream, false).unwrap();
        let (rem, _frame2) = parse_modbus_tcp_frame(rem, false).unwrap();
        assert!(rem.is_empty());
    }
}