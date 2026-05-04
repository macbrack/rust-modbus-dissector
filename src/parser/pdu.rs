// src/parser/pdu.rs
//
// Modbus PDU Parser
//
// The PDU is protocol-version-agnostic — identical over TCP, RTU, and ASCII.
// Structure: [Function Code: 1 byte][Data: N bytes]
//
// Function code determines the entire structure of the data field.
// Exception responses: function code = original FC | 0x80, data = 1 byte exception code.
//
// Covered function codes:
//   0x01  Read Coils
//   0x02  Read Discrete Inputs
//   0x03  Read Holding Registers   ← most common
//   0x04  Read Input Registers
//   0x05  Write Single Coil
//   0x06  Write Single Register
//   0x0F  Write Multiple Coils
//   0x10  Write Multiple Registers ← most common write
//   0x17  Read/Write Multiple Registers
//   0x2B  Read Device Identification (fingerprinting — high detection value)
//   0x80+ Exception responses

use nom::{
    bytes::complete::take,
    number::complete::{be_u16, be_u8},
    IResult,
};

// ---------------------------------------------------------------------------
// Request PDU types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct ReadCoilsRequest {
    pub starting_address: u16,
    pub quantity:         u16,   // 1-2000
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadDiscreteInputsRequest {
    pub starting_address: u16,
    pub quantity:         u16,   // 1-2000
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadHoldingRegistersRequest {
    pub starting_address: u16,
    pub quantity:         u16,   // 1-125
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadInputRegistersRequest {
    pub starting_address: u16,
    pub quantity:         u16,   // 1-125
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteSingleCoilRequest {
    pub output_address: u16,
    pub value:          u16,   // 0xFF00 = ON, 0x0000 = OFF
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteSingleRegisterRequest {
    pub register_address: u16,
    pub value:            u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteMultipleCoilsRequest {
    pub starting_address: u16,
    pub quantity:         u16,
    pub values:           Vec<u8>,   // packed bits
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteMultipleRegistersRequest {
    pub starting_address: u16,
    pub quantity:         u16,
    pub values:           Vec<u16>,  // register values
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadWriteMultipleRegistersRequest {
    pub read_starting_address:  u16,
    pub read_quantity:          u16,
    pub write_starting_address: u16,
    pub write_quantity:         u16,
    pub write_values:           Vec<u16>,
}

// FC 0x2B — Read Device Identification
// High detection value: used for PLC fingerprinting and reconnaissance
#[derive(Debug, Clone, PartialEq)]
pub struct ReadDeviceIdRequest {
    pub mei_type:   u8,   // always 0x0E for device ID
    pub id_code:    u8,   // 0x01=basic, 0x02=regular, 0x03=extended, 0x04=specific
    pub object_id:  u8,
}

// ---------------------------------------------------------------------------
// Response PDU types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct ReadCoilsResponse {
    pub byte_count: u8,
    pub values:     Vec<u8>,   // packed bits
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadRegistersResponse {
    pub registers: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteSingleCoilResponse {
    pub output_address: u16,
    pub value:          u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteSingleRegisterResponse {
    pub register_address: u16,
    pub value:            u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WriteMultipleResponse {
    pub starting_address: u16,
    pub quantity:         u16,
}

// ---------------------------------------------------------------------------
// Exception
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct ExceptionResponse {
    /// Original function code (exception FC minus 0x80)
    pub function_code:  u8,
    pub exception_code: ExceptionCode,
}

#[derive(Debug, Clone, PartialEq)]
#[repr(u8)]
pub enum ExceptionCode {
    IllegalFunction         = 0x01,
    IllegalDataAddress      = 0x02,
    IllegalDataValue        = 0x03,
    ServerDeviceFailure     = 0x04,
    Acknowledge             = 0x05,
    ServerDeviceBusy        = 0x06,
    MemoryParityError       = 0x08,
    GatewayPathUnavailable  = 0x0A,
    GatewayTargetFailed     = 0x0B,
    Unknown(u8),
}

impl From<u8> for ExceptionCode {
    fn from(v: u8) -> Self {
        match v {
            0x01 => Self::IllegalFunction,
            0x02 => Self::IllegalDataAddress,
            0x03 => Self::IllegalDataValue,
            0x04 => Self::ServerDeviceFailure,
            0x05 => Self::Acknowledge,
            0x06 => Self::ServerDeviceBusy,
            0x08 => Self::MemoryParityError,
            0x0A => Self::GatewayPathUnavailable,
            0x0B => Self::GatewayTargetFailed,
            other => Self::Unknown(other),
        }
    }
}

// ---------------------------------------------------------------------------
// Top-level PDU enum
// ---------------------------------------------------------------------------

/// All parsed Modbus PDU variants.
/// Direction (request vs. response) must be inferred from context —
/// Modbus does not tag frames as request or response in the PDU itself.
/// Typically: client→server = request, server→client = response.
#[derive(Debug, Clone, PartialEq)]
pub enum ModbusPdu {
    // Requests
    ReadCoilsReq(ReadCoilsRequest),
    ReadDiscreteInputsReq(ReadDiscreteInputsRequest),
    ReadHoldingRegistersReq(ReadHoldingRegistersRequest),
    ReadInputRegistersReq(ReadInputRegistersRequest),
    WriteSingleCoilReq(WriteSingleCoilRequest),
    WriteSingleRegisterReq(WriteSingleRegisterRequest),
    WriteMultipleCoilsReq(WriteMultipleCoilsRequest),
    WriteMultipleRegistersReq(WriteMultipleRegistersRequest),
    ReadWriteMultipleRegistersReq(ReadWriteMultipleRegistersRequest),
    ReadDeviceIdReq(ReadDeviceIdRequest),

    // Responses
    ReadCoilsResp(ReadCoilsResponse),
    ReadRegistersResp(ReadRegistersResponse),       // FC 03 and 04 share same response format
    WriteSingleCoilResp(WriteSingleCoilResponse),
    WriteSingleRegisterResp(WriteSingleRegisterResponse),
    WriteMultipleResp(WriteMultipleResponse),       // FC 0F and 10 share same response format

    // Exception
    Exception(ExceptionResponse),

    // Unknown — function code not implemented, raw data preserved
    Unknown { function_code: u8, raw: Vec<u8> },
}

impl ModbusPdu {
    /// Human-readable function code name for normalization output.
    pub fn fc_name(&self) -> &'static str {
        match self {
            Self::ReadCoilsReq(_)                    => "READ_COILS",
            Self::ReadDiscreteInputsReq(_)           => "READ_DISCRETE_INPUTS",
            Self::ReadHoldingRegistersReq(_)         => "READ_HOLDING_REGISTERS",
            Self::ReadInputRegistersReq(_)           => "READ_INPUT_REGISTERS",
            Self::WriteSingleCoilReq(_)              => "WRITE_SINGLE_COIL",
            Self::WriteSingleRegisterReq(_)          => "WRITE_SINGLE_REGISTER",
            Self::WriteMultipleCoilsReq(_)           => "WRITE_MULTIPLE_COILS",
            Self::WriteMultipleRegistersReq(_)       => "WRITE_MULTIPLE_REGISTERS",
            Self::ReadWriteMultipleRegistersReq(_)   => "READ_WRITE_MULTIPLE_REGISTERS",
            Self::ReadDeviceIdReq(_)                 => "READ_DEVICE_IDENTIFICATION",
            Self::ReadCoilsResp(_)                   => "READ_COILS_RESP",
            Self::ReadRegistersResp(_)               => "READ_REGISTERS_RESP",
            Self::WriteSingleCoilResp(_)             => "WRITE_SINGLE_COIL_RESP",
            Self::WriteSingleRegisterResp(_)         => "WRITE_SINGLE_REGISTER_RESP",
            Self::WriteMultipleResp(_)               => "WRITE_MULTIPLE_RESP",
            Self::Exception(_)                       => "EXCEPTION",
            Self::Unknown { .. }                     => "UNKNOWN",
        }
    }

    /// Whether this PDU represents a write operation — high detection value.
    pub fn is_write(&self) -> bool {
        matches!(self,
            Self::WriteSingleCoilReq(_)        |
            Self::WriteSingleRegisterReq(_)    |
            Self::WriteMultipleCoilsReq(_)     |
            Self::WriteMultipleRegistersReq(_) |
            Self::ReadWriteMultipleRegistersReq(_)
        )
    }

    /// Whether this is an exception response.
    pub fn is_exception(&self) -> bool {
        matches!(self, Self::Exception(_))
    }

    /// Whether this is a device identification request — reconnaissance indicator.
    pub fn is_recon(&self) -> bool {
        matches!(self, Self::ReadDeviceIdReq(_))
    }
}

// ---------------------------------------------------------------------------
// PDU parser — dispatch on function code
// ---------------------------------------------------------------------------

/// Parse a Modbus PDU from raw bytes.
///
/// The `is_response` hint helps disambiguate cases where request and response
/// share the same function code but have different data layouts.
/// When unknown, pass false — unknown function codes are preserved as Unknown.
pub fn parse_pdu(i: &[u8], is_response: bool) -> IResult<&[u8], ModbusPdu> {
    let (i, fc) = be_u8(i)?;

    match fc {
        // Exception response — FC >= 0x80
        0x80..=0xFF => {
            let (i, ec) = be_u8(i)?;
            Ok((i, ModbusPdu::Exception(ExceptionResponse {
                function_code:  fc & 0x7F,
                exception_code: ExceptionCode::from(ec),
            })))
        }

        0x01 => {
            if is_response {
                let (i, pdu) = parse_read_coils_response(i)?;
                Ok((i, ModbusPdu::ReadCoilsResp(pdu)))
            } else {
                let (i, pdu) = parse_read_coils_request(i)?;
                Ok((i, ModbusPdu::ReadCoilsReq(pdu)))
            }
        }

        0x02 => {
            let (i, pdu) = parse_read_discrete_inputs_request(i)?;
            Ok((i, ModbusPdu::ReadDiscreteInputsReq(pdu)))
        }

        0x03 | 0x04 => {
            if is_response {
                let (i, pdu) = parse_read_registers_response(i)?;
                Ok((i, ModbusPdu::ReadRegistersResp(pdu)))
            } else if fc == 0x03 {
                let (i, pdu) = parse_read_holding_registers_request(i)?;
                Ok((i, ModbusPdu::ReadHoldingRegistersReq(pdu)))
            } else {
                let (i, pdu) = parse_read_input_registers_request(i)?;
                Ok((i, ModbusPdu::ReadInputRegistersReq(pdu)))
            }
        }

        0x05 => {
            if is_response {
                let (i, pdu) = parse_write_single_coil_response(i)?;
                Ok((i, ModbusPdu::WriteSingleCoilResp(pdu)))
            } else {
                let (i, pdu) = parse_write_single_coil_request(i)?;
                Ok((i, ModbusPdu::WriteSingleCoilReq(pdu)))
            }
        }

        0x06 => {
            if is_response {
                let (i, pdu) = parse_write_single_register_response(i)?;
                Ok((i, ModbusPdu::WriteSingleRegisterResp(pdu)))
            } else {
                let (i, pdu) = parse_write_single_register_request(i)?;
                Ok((i, ModbusPdu::WriteSingleRegisterReq(pdu)))
            }
        }

        0x0F => {
            if is_response {
                let (i, pdu) = parse_write_multiple_response(i)?;
                Ok((i, ModbusPdu::WriteMultipleResp(pdu)))
            } else {
                let (i, pdu) = parse_write_multiple_coils_request(i)?;
                Ok((i, ModbusPdu::WriteMultipleCoilsReq(pdu)))
            }
        }

        0x10 => {
            if is_response {
                let (i, pdu) = parse_write_multiple_response(i)?;
                Ok((i, ModbusPdu::WriteMultipleResp(pdu)))
            } else {
                let (i, pdu) = parse_write_multiple_registers_request(i)?;
                Ok((i, ModbusPdu::WriteMultipleRegistersReq(pdu)))
            }
        }

        0x17 => {
            let (i, pdu) = parse_read_write_multiple_registers_request(i)?;
            Ok((i, ModbusPdu::ReadWriteMultipleRegistersReq(pdu)))
        }

        0x2B => {
            let (i, pdu) = parse_read_device_id_request(i)?;
            Ok((i, ModbusPdu::ReadDeviceIdReq(pdu)))
        }

        other => {
            // Unknown function code — preserve raw bytes for analysis
            let raw = i.to_vec();
            Ok((&[], ModbusPdu::Unknown { function_code: other, raw }))
        }
    }
}

// ---------------------------------------------------------------------------
// Individual PDU parsers
// ---------------------------------------------------------------------------

fn parse_read_coils_request(i: &[u8]) -> IResult<&[u8], ReadCoilsRequest> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    Ok((i, ReadCoilsRequest { starting_address, quantity }))
}

fn parse_read_coils_response(i: &[u8]) -> IResult<&[u8], ReadCoilsResponse> {
    let (i, byte_count) = be_u8(i)?;
    let (i, raw)        = take(byte_count)(i)?;
    Ok((i, ReadCoilsResponse { byte_count, values: raw.to_vec() }))
}

fn parse_read_discrete_inputs_request(i: &[u8]) -> IResult<&[u8], ReadDiscreteInputsRequest> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    Ok((i, ReadDiscreteInputsRequest { starting_address, quantity }))
}

fn parse_read_holding_registers_request(i: &[u8]) -> IResult<&[u8], ReadHoldingRegistersRequest> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    Ok((i, ReadHoldingRegistersRequest { starting_address, quantity }))
}

fn parse_read_input_registers_request(i: &[u8]) -> IResult<&[u8], ReadInputRegistersRequest> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    Ok((i, ReadInputRegistersRequest { starting_address, quantity }))
}

fn parse_read_registers_response(i: &[u8]) -> IResult<&[u8], ReadRegistersResponse> {
    let (i, byte_count) = be_u8(i)?;
    let (i, raw)        = take(byte_count)(i)?;
    // Convert byte pairs to u16 register values
    let registers: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    Ok((i, ReadRegistersResponse { registers }))
}

fn parse_write_single_coil_request(i: &[u8]) -> IResult<&[u8], WriteSingleCoilRequest> {
    let (i, output_address) = be_u16(i)?;
    let (i, value)          = be_u16(i)?;
    Ok((i, WriteSingleCoilRequest { output_address, value }))
}

fn parse_write_single_coil_response(i: &[u8]) -> IResult<&[u8], WriteSingleCoilResponse> {
    let (i, output_address) = be_u16(i)?;
    let (i, value)          = be_u16(i)?;
    Ok((i, WriteSingleCoilResponse { output_address, value }))
}

fn parse_write_single_register_request(i: &[u8]) -> IResult<&[u8], WriteSingleRegisterRequest> {
    let (i, register_address) = be_u16(i)?;
    let (i, value)            = be_u16(i)?;
    Ok((i, WriteSingleRegisterRequest { register_address, value }))
}

fn parse_write_single_register_response(i: &[u8]) -> IResult<&[u8], WriteSingleRegisterResponse> {
    let (i, register_address) = be_u16(i)?;
    let (i, value)            = be_u16(i)?;
    Ok((i, WriteSingleRegisterResponse { register_address, value }))
}

fn parse_write_multiple_coils_request(i: &[u8]) -> IResult<&[u8], WriteMultipleCoilsRequest> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    let (i, byte_count)       = be_u8(i)?;
    let (i, raw)              = take(byte_count)(i)?;
    Ok((i, WriteMultipleCoilsRequest {
        starting_address,
        quantity,
        values: raw.to_vec(),
    }))
}

fn parse_write_multiple_registers_request(i: &[u8]) -> IResult<&[u8], WriteMultipleRegistersRequest> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    let (i, byte_count)       = be_u8(i)?;
    let (i, raw)              = take(byte_count)(i)?;
    let values: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    Ok((i, WriteMultipleRegistersRequest { starting_address, quantity, values }))
}

fn parse_write_multiple_response(i: &[u8]) -> IResult<&[u8], WriteMultipleResponse> {
    let (i, starting_address) = be_u16(i)?;
    let (i, quantity)         = be_u16(i)?;
    Ok((i, WriteMultipleResponse { starting_address, quantity }))
}

fn parse_read_write_multiple_registers_request(i: &[u8])
    -> IResult<&[u8], ReadWriteMultipleRegistersRequest>
{
    let (i, read_starting_address)  = be_u16(i)?;
    let (i, read_quantity)          = be_u16(i)?;
    let (i, write_starting_address) = be_u16(i)?;
    let (i, write_quantity)         = be_u16(i)?;
    let (i, byte_count)             = be_u8(i)?;
    let (i, raw)                    = take(byte_count)(i)?;
    let write_values: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    Ok((i, ReadWriteMultipleRegistersRequest {
        read_starting_address,
        read_quantity,
        write_starting_address,
        write_quantity,
        write_values,
    }))
}

fn parse_read_device_id_request(i: &[u8]) -> IResult<&[u8], ReadDeviceIdRequest> {
    let (i, mei_type)  = be_u8(i)?;
    let (i, id_code)   = be_u8(i)?;
    let (i, object_id) = be_u8(i)?;
    Ok((i, ReadDeviceIdRequest { mei_type, id_code, object_id }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// FC 0x03 request: read 3 holding registers starting at address 107
    const FC03_REQUEST: &[u8]  = &[0x03, 0x00, 0x6B, 0x00, 0x03];
    /// FC 0x03 response: 3 registers = 6 bytes
    const FC03_RESPONSE: &[u8] = &[0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64];
    /// FC 0x10 request: write 2 registers at address 0x0001
    const FC10_REQUEST: &[u8]  = &[0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02];
    /// Exception: FC 0x83 (0x03 | 0x80), code 0x02
    const EXCEPTION: &[u8]     = &[0x83, 0x02];

    #[test]
    fn parse_fc03_request() {
        let (_, pdu) = parse_pdu(FC03_REQUEST, false).unwrap();
        match pdu {
            ModbusPdu::ReadHoldingRegistersReq(r) => {
                assert_eq!(r.starting_address, 107);
                assert_eq!(r.quantity, 3);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn parse_fc03_response() {
        let (_, pdu) = parse_pdu(FC03_RESPONSE, true).unwrap();
        match pdu {
            ModbusPdu::ReadRegistersResp(r) => {
                assert_eq!(r.registers.len(), 3);
                assert_eq!(r.registers[0], 0x022B);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn parse_fc10_request() {
        let (_, pdu) = parse_pdu(FC10_REQUEST, false).unwrap();
        match pdu {
            ModbusPdu::WriteMultipleRegistersReq(r) => {
                assert_eq!(r.starting_address, 1);
                assert_eq!(r.quantity, 2);
                assert_eq!(r.values.len(), 2);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn parse_exception() {
        let (_, pdu) = parse_pdu(EXCEPTION, false).unwrap();
        match pdu {
            ModbusPdu::Exception(e) => {
                assert_eq!(e.function_code, 0x03);
                assert_eq!(e.exception_code, ExceptionCode::IllegalDataAddress);
            }
            other => panic!("wrong variant: {:?}", other),
        }
    }

    #[test]
    fn is_write_correct() {
        let (_, pdu) = parse_pdu(FC10_REQUEST, false).unwrap();
        assert!(pdu.is_write());
        let (_, pdu) = parse_pdu(FC03_REQUEST, false).unwrap();
        assert!(!pdu.is_write());
    }

    #[test]
    fn unknown_fc_preserved() {
        let data = &[0x41, 0xDE, 0xAD];
        let (_, pdu) = parse_pdu(data, false).unwrap();
        assert!(matches!(pdu, ModbusPdu::Unknown { function_code: 0x41, .. }));
    }
}