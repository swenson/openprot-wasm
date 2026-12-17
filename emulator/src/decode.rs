// Licensed under the Apache-2.0 license

//! Decodes MCTP control messages (DSP0236) and SPDM messages (DSP0274) into
//! fields for the page to show.
//!
//! The decoder checks nothing. It reads a message as far as it goes, says
//! where a message ends early, and shows the bytes that it does not know. It
//! has no state, so for a field whose size depends on the negotiated
//! algorithms it takes those of OpenPRoT's responder: SHA-384 and ECDSA and
//! ECDH with P-384.

use serde::Serialize;

use crate::x509::hex;

/// The MCTP message type of MCTP control messages (DSP0239).
pub const CONTROL: u8 = 0x00;
/// The MCTP message type of SPDM messages (DSP0239).
pub const SPDM: u8 = 0x05;

/// Size in bytes of a SHA-384 hash.
const HASH_LEN: usize = 48;
/// Size in bytes of an SPDM nonce, and of the random data of a key exchange.
const NONCE_LEN: usize = 32;
/// Size in bytes of an ECDSA P-384 signature, and of an ECDH P-384 public
/// key.
const P384_LEN: usize = 96;
/// Size in bytes of the `RequesterContext` of SPDM 1.3.
const CONTEXT_LEN: usize = 8;

/// A decoded message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Message {
    /// The protocol, e.g. "SPDM".
    pub protocol: String,
    /// The message's name, e.g. "GET_VERSION".
    pub name: String,
    /// The fields in order. Together they have every byte of the message.
    pub fields: Vec<Field>,
}

/// A field of a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Field {
    pub name: String,
    /// The bytes of the field in hex.
    pub bytes: String,
    /// What the bytes mean. Empty for data such as a nonce or a hash.
    pub meaning: String,
}

/// Decodes `message`, the bytes after the type byte of an MCTP message of
/// type `msg_type`.
pub fn decode(msg_type: u8, message: &[u8]) -> Message {
    let mut reader = Reader {
        rest: message,
        fields: Vec::new(),
    };
    // A message that ends early leaves the function at the field where it
    // ends.
    let _ = match msg_type {
        CONTROL => control(&mut reader),
        SPDM => spdm(&mut reader),
        _ => None,
    };
    if !reader.rest.is_empty() {
        let name = if reader.fields.is_empty() {
            "Message"
        } else {
            "More bytes"
        };
        reader.data(name, reader.rest.len());
    }
    let (protocol, name) = describe(msg_type, message);
    Message {
        protocol,
        name,
        fields: reader.fields,
    }
}

/// The protocol and the name of a message. Both control messages and SPDM
/// messages have their code in the second byte.
pub(crate) fn describe(msg_type: u8, message: &[u8]) -> (String, String) {
    let code = message.get(1).copied();
    let name = match msg_type {
        CONTROL => code.map_or("without a command".into(), control_command_name),
        SPDM => code.map_or("without a code".into(), spdm_code_name),
        _ => "message".into(),
    };
    (message_type_name(msg_type), name)
}

/// The name of an MCTP message type (DSP0239).
fn message_type_name(msg_type: u8) -> String {
    match msg_type {
        CONTROL => "MCTP control",
        0x01 => "PLDM",
        0x02 => "NC-SI",
        0x03 => "Ethernet",
        0x04 => "NVMe-MI",
        SPDM => "SPDM",
        0x06 => "Secured message",
        0x7e => "Vendor defined (PCI)",
        0x7f => "Vendor defined (IANA)",
        other => return format!("MCTP type {other}"),
    }
    .into()
}

/// The name of an MCTP control command (DSP0236, Table 12).
fn control_command_name(command: u8) -> String {
    match command {
        0x01 => "Set Endpoint ID",
        0x02 => "Get Endpoint ID",
        0x03 => "Get Endpoint UUID",
        0x04 => "Get MCTP Version Support",
        0x05 => "Get Message Type Support",
        0x06 => "Get Vendor Defined Message Support",
        0x07 => "Resolve Endpoint ID",
        0x08 => "Allocate Endpoint IDs",
        0x09 => "Routing Information Update",
        0x0a => "Get Routing Table Entries",
        0x0b => "Prepare for Endpoint Discovery",
        0x0c => "Endpoint Discovery",
        0x0d => "Discovery Notify",
        0x0e => "Get Network ID",
        0x0f => "Query Hop",
        0x10 => "Resolve UUID",
        other => return format!("command 0x{other:02x}"),
    }
    .into()
}

/// The name of an MCTP control completion code (DSP0236, Table 13).
pub(crate) fn completion_code_name(code: u8) -> &'static str {
    match code {
        0x00 => "SUCCESS",
        0x01 => "ERROR",
        0x02 => "ERROR_INVALID_DATA",
        0x03 => "ERROR_INVALID_LENGTH",
        0x04 => "ERROR_NOT_READY",
        0x05 => "ERROR_UNSUPPORTED_CMD",
        0x80..=0xff => "an error of the command",
        _ => "unknown",
    }
}

/// The name of an SPDM request or response code.
pub(crate) fn spdm_code_name(code: u8) -> String {
    match code {
        0x81 => "GET_DIGESTS",
        0x82 => "GET_CERTIFICATE",
        0x83 => "CHALLENGE",
        0x84 => "GET_VERSION",
        0x85 => "CHUNK_SEND",
        0x86 => "CHUNK_GET",
        0xe0 => "GET_MEASUREMENTS",
        0xe1 => "GET_CAPABILITIES",
        0xe3 => "NEGOTIATE_ALGORITHMS",
        0xe4 => "KEY_EXCHANGE",
        0xe5 => "FINISH",
        0xe6 => "PSK_EXCHANGE",
        0xe7 => "PSK_FINISH",
        0xe8 => "HEARTBEAT",
        0xe9 => "KEY_UPDATE",
        0xea => "GET_ENCAPSULATED_REQUEST",
        0xeb => "DELIVER_ENCAPSULATED_RESPONSE",
        0xec => "END_SESSION",
        0xed => "GET_CSR",
        0xee => "SET_CERTIFICATE",
        0xfe => "VENDOR_DEFINED_REQUEST",
        0x01 => "DIGESTS",
        0x02 => "CERTIFICATE",
        0x03 => "CHALLENGE_AUTH",
        0x04 => "VERSION",
        0x05 => "CHUNK_SEND_ACK",
        0x06 => "CHUNK_RESPONSE",
        0x60 => "MEASUREMENTS",
        0x61 => "CAPABILITIES",
        0x63 => "ALGORITHMS",
        0x64 => "KEY_EXCHANGE_RSP",
        0x65 => "FINISH_RSP",
        0x66 => "PSK_EXCHANGE_RSP",
        0x67 => "PSK_FINISH_RSP",
        0x68 => "HEARTBEAT_ACK",
        0x69 => "KEY_UPDATE_ACK",
        0x6a => "ENCAPSULATED_REQUEST",
        0x6b => "ENCAPSULATED_RESPONSE_ACK",
        0x6c => "END_SESSION_ACK",
        0x6d => "CSR",
        0x6e => "SET_CERTIFICATE_RSP",
        0x7e => "VENDOR_DEFINED_RESPONSE",
        0x7f => "ERROR",
        other => return format!("code 0x{other:02x}"),
    }
    .into()
}

/// The name of an SPDM error code.
pub(crate) fn spdm_error_name(code: u8) -> &'static str {
    match code {
        0x01 => "InvalidRequest",
        0x03 => "Busy",
        0x04 => "UnexpectedRequest",
        0x05 => "Unspecified",
        0x06 => "DecryptError",
        0x07 => "UnsupportedRequest",
        0x08 => "RequestInFlight",
        0x09 => "InvalidResponseCode",
        0x0a => "SessionLimitExceeded",
        0x0b => "SessionRequired",
        0x0c => "ResetRequired",
        0x0d => "ResponseTooLarge",
        0x0e => "RequestTooLarge",
        0x0f => "LargeResponse",
        0x10 => "MessageLost",
        0x41 => "VersionMismatch",
        0x42 => "ResponseNotReady",
        0x43 => "RequestResynch",
        0x44 => "OperationFailed",
        0xff => "vendor defined",
        _ => "unknown",
    }
}

/// Reads a message from its start and collects its fields. A method returns
/// `None` if the message ends before the end of the field.
struct Reader<'a> {
    rest: &'a [u8],
    fields: Vec<Field>,
}

impl<'a> Reader<'a> {
    /// Reads a field of `len` bytes and shows what `meaning` makes of them.
    fn field(
        &mut self,
        name: &str,
        len: usize,
        meaning: impl FnOnce(&[u8]) -> String,
    ) -> Option<&'a [u8]> {
        let complete = self.rest.len() >= len;
        let (bytes, rest) = self.rest.split_at(len.min(self.rest.len()));
        self.rest = rest;
        self.fields.push(Field {
            name: name.into(),
            bytes: hex(bytes),
            meaning: if complete {
                meaning(bytes)
            } else {
                format!("The message ends here, {} of {len} bytes in", bytes.len())
            },
        });
        complete.then_some(bytes)
    }

    /// Reads a field with no meaning to show, if it is not empty.
    fn data(&mut self, name: &str, len: usize) -> Option<&'a [u8]> {
        if len == 0 {
            return Some(&[]);
        }
        self.field(name, len, |_| String::new())
    }

    /// Reads a little-endian number of `len` bytes, at most 4.
    fn number(
        &mut self,
        name: &str,
        len: usize,
        meaning: impl FnOnce(u32) -> String,
    ) -> Option<u32> {
        self.field(name, len, |bytes| meaning(little_endian(bytes)))
            .map(little_endian)
    }

    /// Reads a number that is a count or a size.
    fn count(&mut self, name: &str, len: usize) -> Option<usize> {
        self.number(name, len, |n| n.to_string())
            .map(|n| n as usize)
    }

    /// Reads a set of flags. `names` has the name of each bit, from bit 0.
    fn flags(&mut self, name: &str, len: usize, names: &[&str]) -> Option<u32> {
        self.number(name, len, |bits| flag_names(bits, names))
    }

    /// Reads the length of the opaque data and the data.
    fn opaque_data(&mut self) -> Option<()> {
        let len = self.count("Opaque data length", 2)?;
        self.data("Opaque data", len)?;
        Some(())
    }
}

fn little_endian(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .rev()
        .fold(0, |n, &byte| (n << 8) | u32::from(byte))
}

/// The names of the bits that are set in `bits`.
fn flag_names(bits: u32, names: &[&str]) -> String {
    if bits == 0 {
        return "none".into();
    }
    (0..32)
        .filter(|bit| bits & (1 << bit) != 0)
        .map(|bit| match names.get(bit) {
            Some(name) if !name.is_empty() => name.to_string(),
            _ => format!("bit {bit}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The slots whose bits are set in `mask`.
fn slots(mask: u32) -> String {
    const NAMES: [&str; 8] = ["0", "1", "2", "3", "4", "5", "6", "7"];
    if mask == 0 {
        return "none".into();
    }
    format!("slot {}", flag_names(mask, &NAMES))
}

/// Decodes an MCTP control message.
fn control(r: &mut Reader) -> Option<()> {
    let header = r.number("Instance", 1, |byte| {
        let kind = match (byte & 0x80 != 0, byte & 0x40 != 0) {
            (true, false) => "request",
            (true, true) => "datagram",
            (false, _) => "response",
        };
        format!("{kind}, instance ID {}", byte & 0x1f)
    })?;
    let command = r.number("Command", 1, |code| control_command_name(code as u8))?;
    if header & 0x80 != 0 {
        return control_request(r, command);
    }
    let completion = r.number("Completion code", 1, |code| {
        completion_code_name(code as u8).into()
    })?;
    if completion != 0 {
        return Some(());
    }
    control_response(r, command)
}

fn control_request(r: &mut Reader, command: u32) -> Option<()> {
    match command {
        0x01 => {
            r.number("Operation", 1, |byte| {
                match byte & 0x03 {
                    0 => "Set EID",
                    1 => "Force EID",
                    2 => "Reset EID",
                    _ => "Set Discovered Flag",
                }
                .into()
            })?;
            r.count("Endpoint ID", 1)?;
        }
        0x04 => {
            r.number("Message type", 1, |msg_type| match msg_type {
                0xff => "the MCTP base specification".into(),
                _ => message_type_name(msg_type as u8),
            })?;
        }
        _ => {}
    }
    Some(())
}

fn control_response(r: &mut Reader, command: u32) -> Option<()> {
    match command {
        0x01 => {
            r.number("Status", 1, |byte| {
                let assignment = match (byte >> 4) & 0x03 {
                    0 => "accepted",
                    1 => "rejected",
                    _ => "reserved value",
                };
                let pool = match byte & 0x03 {
                    0 => "no endpoint ID pool",
                    1 => "needs an endpoint ID pool",
                    2 => "has an endpoint ID pool",
                    _ => "reserved value",
                };
                format!("{assignment}, {pool}")
            })?;
            r.count("Endpoint ID", 1)?;
            r.count("Endpoint ID pool size", 1)?;
        }
        0x02 => {
            r.count("Endpoint ID", 1)?;
            r.number("Endpoint type", 1, |byte| {
                let endpoint = match (byte >> 4) & 0x03 {
                    0 => "simple endpoint",
                    1 => "bus owner or bridge",
                    _ => "reserved value",
                };
                let id = match byte & 0x03 {
                    0 => "dynamic endpoint ID",
                    1 => "static endpoint ID",
                    2 => "static endpoint ID, in use",
                    _ => "static endpoint ID, another one is in use",
                };
                format!("{endpoint}, {id}")
            })?;
            r.data("Medium-specific", 1)?;
        }
        0x03 => {
            r.data("UUID", 16)?;
        }
        0x04 => {
            for _ in 0..r.count("Number of versions", 1)? {
                r.field("Version", 4, control_version)?;
            }
        }
        0x05 => {
            for _ in 0..r.count("Number of message types", 1)? {
                r.number("Message type", 1, |t| message_type_name(t as u8))?;
            }
        }
        _ => {}
    }
    Some(())
}

/// An MCTP version: major, minor, update and alpha (DSP0236, clause 12.6.1).
fn control_version(bytes: &[u8]) -> String {
    // Each number is two BCD digits. A first digit of 0xf is left out.
    let number = |byte: u8| match byte >> 4 {
        0xf => format!("{:x}", byte & 0x0f),
        _ => format!("{byte:02x}"),
    };
    let mut version = format!("{}.{}", number(bytes[0]), number(bytes[1]));
    if bytes[2] != 0xff {
        version += &format!(".{}", number(bytes[2]));
    }
    if bytes[3] != 0 {
        version.push(char::from(bytes[3]));
    }
    version
}

/// The names of the capability flags, from bit 0. `MEAS_CAP`, `PSK_CAP`,
/// `EP_INFO_CAP` and `MULTI_KEY_CAP` have two bits.
const CAPABILITIES: [&str; 32] = [
    "CACHE_CAP",
    "CERT_CAP",
    "CHAL_CAP",
    "MEAS_CAP (no signature)",
    "MEAS_CAP (signature)",
    "MEAS_FRESH_CAP",
    "ENCRYPT_CAP",
    "MAC_CAP",
    "MUT_AUTH_CAP",
    "KEY_EX_CAP",
    "PSK_CAP",
    "PSK_CAP (with context)",
    "ENCAP_CAP",
    "HBEAT_CAP",
    "KEY_UPD_CAP",
    "HANDSHAKE_IN_THE_CLEAR_CAP",
    "PUB_KEY_ID_CAP",
    "CHUNK_CAP",
    "ALIAS_CERT_CAP",
    "SET_CERT_CAP",
    "CSR_CAP",
    "CERT_INSTALL_RESET_CAP",
    "EP_INFO_CAP (no signature)",
    "EP_INFO_CAP (signature)",
    "MEL_CAP",
    "EVENT_CAP",
    "MULTI_KEY_CAP (only)",
    "MULTI_KEY_CAP (negotiated)",
    "GET_KEY_PAIR_INFO_CAP",
    "SET_KEY_PAIR_INFO_CAP",
    "SET_KEY_PAIR_RESET_CAP",
    "LARGE_RESP_CAP",
];

const MEASUREMENT_SPECIFICATIONS: [&str; 1] = ["DMTF"];
const OTHER_PARAMETERS: [&str; 5] = ["", "OpaqueDataFmt1", "", "", "MultiKeyConn"];
const MEASUREMENT_HASHES: [&str; 8] = [
    "raw bit stream",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "SM3-256",
];
const SIGNATURE_ALGORITHMS: [&str; 12] = [
    "RSASSA-2048",
    "RSAPSS-2048",
    "RSASSA-3072",
    "RSAPSS-3072",
    "ECDSA P-256",
    "RSASSA-4096",
    "RSAPSS-4096",
    "ECDSA P-384",
    "ECDSA P-521",
    "SM2 P-256",
    "Ed25519",
    "Ed448",
];
const HASHES: [&str; 7] = [
    "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "SM3-256",
];
const KEY_EXCHANGES: [&str; 7] = [
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "SM2 P-256",
];
const CIPHERS: [&str; 4] = ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "SM4-GCM"];

const V12: u32 = 0x12;
const V13: u32 = 0x13;
const V14: u32 = 0x14;

/// Decodes an SPDM message. The fields are those of SPDM 1.2, with the
/// additions of 1.3 and 1.4 to the messages that OpenPRoT's responder
/// supports.
fn spdm(r: &mut Reader) -> Option<()> {
    let version = r.number("SPDM version", 1, |v| format!("{}.{}", v >> 4, v & 0x0f))?;
    let code = r.number("Code", 1, |code| spdm_code_name(code as u8))?;
    match code {
        // GET_DIGESTS, GET_VERSION, HEARTBEAT, HEARTBEAT_ACK and
        // END_SESSION_ACK
        0x81 | 0x84 | 0xe8 | 0x68 | 0x6c => r.data("Reserved", 2).map(|_| ()),
        0x04 => version_response(r),
        0xe1 | 0x61 => capabilities(r, version),
        0xe3 | 0x63 => algorithms(r, code == 0x63),
        0x01 => digests(r, version),
        0x82 | 0x02 => certificate(r, version, code == 0x02),
        0x83 => {
            slot(r)?;
            summary_hash_type(r)?;
            r.data("Nonce", NONCE_LEN)?;
            requester_context(r, version)
        }
        0x03 => challenge_auth(r, version),
        0xe0 => get_measurements(r, version),
        0x60 => measurements(r, version),
        0x86 | 0x06 => chunk(r, version, code == 0x06),
        0xe4 => key_exchange(r),
        0x64 => key_exchange_response(r),
        0xe5 => finish(r, version),
        0x65 => {
            r.data("Reserved", 2)?;
            if version >= V14 {
                r.opaque_data()?;
            }
            Some(())
        }
        0xec => {
            r.flags("Attributes", 1, &["clear the negotiated state"])?;
            r.data("Reserved", 1).map(|_| ())
        }
        0x7f => error(r),
        _ => {
            r.data("Param1", 1)?;
            r.data("Param2", 1).map(|_| ())
        }
    }
}

fn slot(r: &mut Reader) -> Option<()> {
    r.number("Slot", 1, |slot| (slot & 0x0f).to_string())
        .map(|_| ())
}

fn summary_hash_type(r: &mut Reader) -> Option<()> {
    r.number("Measurement summary", 1, |kind| {
        match kind {
            0x00 => "none",
            0x01 => "measurements of the trusted computing base",
            0xff => "all measurements",
            _ => "reserved value",
        }
        .into()
    })
    .map(|_| ())
}

fn requester_context(r: &mut Reader, version: u32) -> Option<()> {
    if version >= V13 {
        r.data("Requester context", CONTEXT_LEN)?;
    }
    Some(())
}

fn version_response(r: &mut Reader) -> Option<()> {
    r.data("Reserved", 3)?;
    for _ in 0..r.count("Number of versions", 1)? {
        // [UpdateVersionNumber, Alpha][MajorVersion, MinorVersion]
        r.field("Version", 2, |v| {
            let mut version = format!("{}.{}.{}", v[1] >> 4, v[1] & 0x0f, v[0] >> 4);
            if v[0] & 0x0f != 0 {
                version += &format!(", alpha {}", v[0] & 0x0f);
            }
            version
        })?;
    }
    Some(())
}

fn capabilities(r: &mut Reader, version: u32) -> Option<()> {
    r.data("Reserved", 3)?;
    r.number("Cryptographic timeout", 1, |exponent| {
        format!("2^{exponent} µs")
    })?;
    if version >= V14 {
        r.flags("Extended flags", 2, &["SLOT_MGMT_CAP"])?;
    } else {
        r.data("Reserved", 2)?;
    }
    r.flags("Flags", 4, &CAPABILITIES)?;
    if version >= V12 {
        r.number("Data transfer size", 4, |n| format!("{n} bytes"))?;
        r.number("Largest SPDM message", 4, |n| format!("{n} bytes"))?;
    }
    Some(())
}

/// `NEGOTIATE_ALGORITHMS`, or `ALGORITHMS` if `response` is set.
fn algorithms(r: &mut Reader, response: bool) -> Option<()> {
    let structures = r.count("Number of algorithm structures", 1)?;
    r.data("Reserved", 1)?;
    r.count("Length", 2)?;
    r.flags("Measurement specification", 1, &MEASUREMENT_SPECIFICATIONS)?;
    r.flags("Other parameters", 1, &OTHER_PARAMETERS)?;
    if response {
        r.flags("Measurement hash", 4, &MEASUREMENT_HASHES)?;
    }
    r.flags("Signature algorithm", 4, &SIGNATURE_ALGORITHMS)?;
    r.flags("Hash algorithm", 4, &HASHES)?;
    r.flags(
        "Post-quantum signature algorithm",
        4,
        &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    )?;
    r.data("Reserved", if response { 7 } else { 8 })?;
    if response {
        r.data("Measurement extension log specification", 1)?;
    }
    let extended =
        r.count("Extended signature algorithms", 1)? + r.count("Extended hash algorithms", 1)?;
    if response {
        r.data("Reserved", 2)?;
    } else {
        r.data("Reserved", 1)?;
        r.data("Measurement extension log specification", 1)?;
    }
    r.data("Extended algorithms", 4 * extended)?;
    for _ in 0..structures {
        algorithm_structure(r)?;
    }
    Some(())
}

/// An algorithm structure: [AlgType][AlgCount][AlgSupported x2], then four
/// bytes for each extended algorithm.
fn algorithm_structure(r: &mut Reader) -> Option<()> {
    let (name, algorithms): (&str, &[&str]) = match r.rest.first() {
        Some(2) => ("Key exchange", &KEY_EXCHANGES),
        Some(3) => ("Cipher", &CIPHERS),
        Some(4) => ("Requester signature algorithm", &SIGNATURE_ALGORITHMS),
        Some(5) => ("Key schedule", &["SPDM"]),
        _ => ("Algorithm structure", &[]),
    };
    let bytes = r.field(name, 4, |bytes| {
        flag_names(little_endian(&bytes[2..]), algorithms)
    })?;
    r.data("Extended algorithms", 4 * usize::from(bytes[1] & 0x0f))?;
    Some(())
}

fn digests(r: &mut Reader, version: u32) -> Option<()> {
    if version >= V13 {
        r.number("Supported slots", 1, slots)?;
    } else {
        r.data("Reserved", 1)?;
    }
    let mask = r.number("Slots with a chain", 1, slots)?;
    for slot in (0..8).filter(|slot| mask & (1 << slot) != 0) {
        r.data(&format!("Digest of slot {slot}"), HASH_LEN)?;
    }
    Some(())
}

/// `GET_CERTIFICATE`, or `CERTIFICATE` if `response` is set.
fn certificate(r: &mut Reader, version: u32, response: bool) -> Option<()> {
    // Bit 7 of the slot asks for 32-bit sizes in SPDM 1.4.
    let large = version >= V14 && r.rest.first().is_some_and(|slot| slot & 0x80 != 0);
    slot(r)?;
    let (first, second) = if response {
        r.number("Certificate model", 1, |model| {
            match model & 0x07 {
                0 => "none given",
                1 => "DeviceCert",
                2 => "AliasCert",
                3 => "GenericCert",
                _ => "reserved value",
            }
            .into()
        })?;
        ("Portion length", "Remaining length")
    } else {
        r.flags("Attributes", 1, &["only the size of the chain"])?;
        ("Offset", "Length")
    };
    let mut portion = r.count(first, 2)?;
    r.count(second, 2)?;
    if large {
        portion = r.count(&format!("{first}, 32 bits"), 4)?;
        r.count(&format!("{second}, 32 bits"), 4)?;
    }
    if response {
        r.data("Portion of the chain", portion)?;
    }
    Some(())
}

fn challenge_auth(r: &mut Reader, version: u32) -> Option<()> {
    slot(r)?;
    r.number("Slots with a chain", 1, slots)?;
    r.data("Hash of the certificate chain", HASH_LEN)?;
    r.data("Nonce", NONCE_LEN)?;
    let context = if version >= V13 { CONTEXT_LEN } else { 0 };
    if opaque_data_at(r.rest, HASH_LEN, context + P384_LEN) {
        r.data("Measurement summary hash", HASH_LEN)?;
    }
    r.opaque_data()?;
    requester_context(r, version)?;
    r.data("Signature", P384_LEN).map(|_| ())
}

/// Whether the length of opaque data at `offset` in `rest` leaves `after`
/// bytes behind the data. A response does not say whether it has a
/// measurement summary hash before the opaque data, and this tells.
fn opaque_data_at(rest: &[u8], offset: usize, after: usize) -> bool {
    rest.get(offset..offset + 2)
        .is_some_and(|len| offset + 2 + little_endian(len) as usize + after == rest.len())
}

fn get_measurements(r: &mut Reader, version: u32) -> Option<()> {
    let attributes = r.flags("Attributes", 1, &["signature", "raw bit stream"])?;
    r.number("Measurements", 1, |operation| match operation {
        0x00 => "only their number".into(),
        0xff => "all".into(),
        index => format!("index {index}"),
    })?;
    if attributes & 0x01 != 0 {
        r.data("Nonce", NONCE_LEN)?;
        slot(r)?;
    }
    requester_context(r, version)
}

fn measurements(r: &mut Reader, version: u32) -> Option<()> {
    r.count("Number of measurements", 1)?;
    r.number("Slot", 1, |byte| {
        let changed = match (byte >> 4) & 0x03 {
            1 => ", the measurements changed while they were read",
            2 => ", the measurements did not change while they were read",
            _ => "",
        };
        format!("{}{changed}", byte & 0x0f)
    })?;
    let blocks = r.count("Number of blocks", 1)?;
    r.count("Record length", 3)?;
    for _ in 0..blocks {
        r.count("Measurement index", 1)?;
        r.flags("Measurement specification", 1, &MEASUREMENT_SPECIFICATIONS)?;
        r.count("Measurement size", 2)?;
        r.number("Measurement type", 1, measurement_type)?;
        let size = r.count("Value size", 2)?;
        r.data("Value", size)?;
    }
    r.data("Nonce", NONCE_LEN)?;
    r.opaque_data()?;
    requester_context(r, version)?;
    // Only a response to a request for a signature has one.
    if !r.rest.is_empty() {
        r.data("Signature", P384_LEN)?;
    }
    Some(())
}

/// The type of a DMTF measurement.
fn measurement_type(byte: u32) -> String {
    let kind = match byte & 0x7f {
        0 => "immutable ROM",
        1 => "mutable firmware",
        2 => "hardware configuration",
        3 => "firmware configuration",
        4 => "freeform measurement manifest",
        5 => "device mode",
        6 => "version of the mutable firmware",
        7 => "security version number of the mutable firmware",
        _ => "other",
    };
    let form = if byte & 0x80 == 0 {
        "digest"
    } else {
        "raw bit stream"
    };
    format!("{kind}, {form}")
}

/// `CHUNK_GET`, or `CHUNK_RESPONSE` if `response` is set.
fn chunk(r: &mut Reader, version: u32, response: bool) -> Option<()> {
    if response {
        r.flags("Attributes", 1, &["last chunk"])?;
    } else {
        r.data("Reserved", 1)?;
    }
    r.data("Handle", 1)?;
    let sequence = if version >= V14 {
        r.count("Chunk number", 4)?
    } else {
        r.count("Chunk number", 2)?
    };
    if !response {
        return Some(());
    }
    if version < V14 {
        r.data("Reserved", 2)?;
    }
    let size = r.count("Chunk size", 4)?;
    if sequence == 0 {
        r.number("Size of the whole response", 4, |n| format!("{n} bytes"))?;
    }
    r.data("Chunk", size)?;
    Some(())
}

fn key_exchange(r: &mut Reader) -> Option<()> {
    summary_hash_type(r)?;
    slot(r)?;
    r.data("Requester's part of the session ID", 2)?;
    r.flags("Session policy", 1, &["TerminationPolicy"])?;
    r.data("Reserved", 1)?;
    r.data("Random data", NONCE_LEN)?;
    r.data("ECDH public key", P384_LEN)?;
    r.opaque_data()
}

fn key_exchange_response(r: &mut Reader) -> Option<()> {
    r.number("Heartbeat period", 1, |seconds| format!("{seconds} s"))?;
    r.data("Reserved", 1)?;
    r.data("Responder's part of the session ID", 2)?;
    r.number("Mutual authentication", 1, |kind| {
        if kind == 0 { "no" } else { "requested" }.into()
    })?;
    slot(r)?;
    r.data("Random data", NONCE_LEN)?;
    r.data("ECDH public key", P384_LEN)?;
    // ResponderVerifyData is there unless the handshake is in the clear.
    if [P384_LEN, P384_LEN + HASH_LEN]
        .iter()
        .any(|&after| opaque_data_at(r.rest, HASH_LEN, after))
    {
        r.data("Measurement summary hash", HASH_LEN)?;
    }
    r.opaque_data()?;
    r.data("Signature", P384_LEN)?;
    if !r.rest.is_empty() {
        r.data("ResponderVerifyData", HASH_LEN)?;
    }
    Some(())
}

fn finish(r: &mut Reader, version: u32) -> Option<()> {
    let attributes = r.flags("Attributes", 1, &["signature of the requester"])?;
    slot(r)?;
    if version >= V14 {
        r.opaque_data()?;
    }
    if attributes & 0x01 != 0 {
        r.data("Signature", P384_LEN)?;
    }
    r.data("RequesterVerifyData", HASH_LEN).map(|_| ())
}

fn error(r: &mut Reader) -> Option<()> {
    let code = r.number("Error code", 1, |code| spdm_error_name(code as u8).into())?;
    match code {
        // UnsupportedRequest: the code of the request
        0x07 => {
            r.number("Request code", 1, |code| spdm_code_name(code as u8))?;
        }
        _ => {
            r.data("Error data", 1)?;
        }
    }
    if code == 0x0f {
        r.data("Handle for CHUNK_GET", 1)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes `message`, checks that the fields have all its bytes, and
    /// returns each field as "name: meaning".
    fn fields(msg_type: u8, message: &[u8]) -> Vec<String> {
        let decoded = decode(msg_type, message);
        let bytes: String = decoded.fields.iter().map(|f| f.bytes.as_str()).collect();
        assert_eq!(bytes, hex(message));
        decoded
            .fields
            .iter()
            .map(|f| format!("{}: {}", f.name, f.meaning))
            .collect()
    }

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    // The messages below are responses of OpenPRoT's runtime image.

    #[test]
    fn decodes_mctp_control_messages() {
        assert_eq!(
            fields(CONTROL, &bytes("0002000a0300")),
            [
                "Instance: response, instance ID 0",
                "Command: Get Endpoint ID",
                "Completion code: SUCCESS",
                "Endpoint ID: 10",
                "Endpoint type: simple endpoint, static endpoint ID, another one is in use",
                "Medium-specific: ",
            ]
        );
        let versions = fields(CONTROL, &bytes("00040004f1f0ff00f1f1ff00f1f2ff00f1f3f100"));
        assert_eq!(
            versions[4..],
            [
                "Version: 1.0",
                "Version: 1.1",
                "Version: 1.2",
                "Version: 1.3.1"
            ]
        );
        // The command is the last thing to read in a refusal.
        assert_eq!(
            fields(CONTROL, &bytes("000605"))[2],
            "Completion code: ERROR_UNSUPPORTED_CMD"
        );
    }

    #[test]
    fn decodes_the_negotiation() {
        assert_eq!(
            fields(SPDM, &bytes("100400000003001400130012"))[3..],
            [
                "Number of versions: 3",
                "Version: 1.4.0",
                "Version: 1.3.0",
                "Version: 1.2.0"
            ]
        );
        assert_eq!(
            fields(SPDM, &bytes("1261000000140000d60206000004000000040000"))[3..],
            [
                "Cryptographic timeout: 2^20 µs",
                "Reserved: ",
                "Flags: CERT_CAP, CHAL_CAP, MEAS_CAP (signature), ENCRYPT_CAP, MAC_CAP, \
                 KEY_EX_CAP, CHUNK_CAP, ALIAS_CERT_CAP",
                "Data transfer size: 1024 bytes",
                "Largest SPDM message: 1024 bytes",
            ]
        );
        let algorithms = fields(
            SPDM,
            &bytes(
                "126303003000010004000000800000000200000000000000000000000000000000000000\
                 022010000320020005200100",
            ),
        );
        for field in [
            "Measurement hash: SHA-384",
            "Signature algorithm: ECDSA P-384",
            "Hash algorithm: SHA-384",
            "Key exchange: secp384r1",
            "Cipher: AES-256-GCM",
            "Key schedule: SPDM",
        ] {
            assert!(algorithms.iter().any(|f| f == field), "{field}");
        }
    }

    #[test]
    fn finds_the_measurement_summary_hash() {
        // CHALLENGE_AUTH with opaque data of two bytes.
        let mut message = vec![0x12, 0x03, 0, 1];
        message.extend([0xaa; HASH_LEN + NONCE_LEN]);
        let tail = [&[2, 0, 1, 2][..], &[0xbb; P384_LEN]].concat();
        let without = [&message[..], &tail].concat();
        let with = [&message[..], &[0xcc; HASH_LEN], &tail].concat();
        let summary = "Measurement summary hash: ".to_string();
        assert!(!fields(SPDM, &without).contains(&summary));
        assert!(fields(SPDM, &with).contains(&summary));
        assert_eq!(fields(SPDM, &with).last().unwrap(), "Signature: ");
    }

    #[test]
    fn shows_where_a_message_ends_and_bytes_after_it() {
        assert_eq!(
            fields(SPDM, &[0x12, 0x82, 0, 0, 0, 0, 1])[4..],
            [
                "Offset: 0",
                "Length: The message ends here, 1 of 2 bytes in"
            ]
        );
        assert_eq!(
            fields(SPDM, &[0x10, 0x84, 0, 0, 9, 9])[3],
            "More bytes: ".to_string()
        );
        assert_eq!(fields(1, &[0x80, 0x00, 0x02]), ["Message: "]);
        assert_eq!(fields(7, &[]), [""; 0]);
    }

    /// No message makes the decoder panic, and no byte is left out.
    #[test]
    fn takes_any_bytes() {
        for version in [0x10, 0x12, 0x13, 0x14, 0xff] {
            for code in 0..=255 {
                for fill in [0x00, 0x01, 0x80, 0xff] {
                    for len in [0, 1, 2, 3, 7, 40, 300] {
                        let mut message = vec![version, code];
                        message.resize(2 + len, fill);
                        fields(SPDM, &message);
                        message[0] = fill;
                        fields(CONTROL, &message);
                    }
                }
            }
        }
    }
}
