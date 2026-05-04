// src/parser/mbap.rs
//
// Modbus Application Protocol (MBAP) Header Parser
//
// The MBAP header is the TCP transport wrapper for Modbus TCP.
// It is 7 bytes total and precedes every Modbus TCP PDU.
//
// Layout:
//   [0..2]  Transaction ID  - u16 big-endian, client-generated, echoed in response
//   [2..4]  Protocol ID     - u16 big-endian, always 0x0000 for Modbus
//   [4..6]  Length          - u16 big-endian, number of bytes following (includes unit_id)
//   [6]     Unit ID         - u8, slave device address (relevant on serial gateways)

use nom::{
    combinator::verify,
    number::complete::{be_u16, be_u8},
    IResult,
};

/// The 7-byte MBAP header that precedes every Modbus TCP frame.
#[derive(Debug, Clone, PartialEq)]
pub struct MbapHeader {
    /// Client-generated ID echoed in the server response.
    /// Used to match requests to responses on the same TCP connection.
    pub transaction_id: u16,

    /// Always 0x0000 for Modbus. Non-zero values indicate a different
    /// protocol encapsulated in the Modbus framing — worth flagging in detection.
    pub protocol_id: u16,

    /// Number of bytes that follow, including the unit_id byte.
    /// PDU length = length - 1.
    pub length: u16,

    /// Identifies the slave device. On a direct TCP connection this is
    /// typically 0x00 or 0xFF. On a gateway to serial Modbus devices,
    /// this maps to the RTU slave address (1-247).
    pub unit_id: u8,
}

impl MbapHeader {
    /// Returns the expected PDU length in bytes.
    /// The length field includes unit_id (1 byte), so PDU = length - 1.
    pub fn pdu_len(&self) -> usize {
        (self.length as usize).saturating_sub(1)
    }
}

/// Parse a 7-byte MBAP header from the input slice.
///
/// Returns (remaining_bytes, MbapHeader) on success.
/// Rejects frames where protocol_id != 0x0000.
pub fn parse_mbap(i: &[u8]) -> IResult<&[u8], MbapHeader> {
    let (i, transaction_id) = be_u16(i)?;

    // Protocol ID must be 0x0000 for valid Modbus.
    // Non-zero values are anomalous and worth detecting separately.
    let (i, protocol_id) = verify(be_u16, |&v| v == 0x0000)(i)?;

    let (i, length)  = be_u16(i)?;
    let (i, unit_id) = be_u8(i)?;

    Ok((i, MbapHeader { transaction_id, protocol_id, length, unit_id }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Valid MBAP header: TID=1, PID=0, LEN=6, UID=1
    const VALID_MBAP: &[u8] = &[
        0x00, 0x01,  // transaction_id = 1
        0x00, 0x00,  // protocol_id    = 0 (Modbus)
        0x00, 0x06,  // length         = 6
        0x01,        // unit_id        = 1
    ];

    #[test]
    fn parses_valid_mbap() {
        let (rem, hdr) = parse_mbap(VALID_MBAP).expect("should parse");
        assert_eq!(hdr.transaction_id, 1);
        assert_eq!(hdr.protocol_id,    0);
        assert_eq!(hdr.length,         6);
        assert_eq!(hdr.unit_id,        1);
        assert_eq!(hdr.pdu_len(),       5); // 6 - 1
        assert!(rem.is_empty());
    }

    #[test]
    fn rejects_nonzero_protocol_id() {
        let mut bad = VALID_MBAP.to_vec();
        bad[3] = 0x01; // corrupt protocol_id
        assert!(parse_mbap(&bad).is_err());
    }

    #[test]
    fn rejects_truncated_header() {
        assert!(parse_mbap(&VALID_MBAP[..4]).is_err());
    }

    #[test]
    fn rejects_empty_input() {
        assert!(parse_mbap(&[]).is_err());
    }

    #[test]
    fn pdu_len_handles_underflow() {
        // length = 0 should not underflow to a huge usize
        let hdr = MbapHeader { transaction_id: 0, protocol_id: 0, length: 0, unit_id: 0 };
        assert_eq!(hdr.pdu_len(), 0);
    }
}