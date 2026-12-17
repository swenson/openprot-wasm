// Licensed under the Apache-2.0 license

//! Driver for OpenPRoT's VeeR SPDM responder image
//! (`//product/caliptra_mcu/tests/spdm:spdm_image`): the SPDM requester.
//!
//! It follows `product/caliptra_mcu/tests/spdm/host_test.rs` in OpenPRoT. Each SPDM
//! request goes to the device as an MCTP message over I3C. The driver
//! negotiates a connection (`GET_VERSION`, `GET_CAPABILITIES`,
//! `NEGOTIATE_ALGORITHMS`) and checks each response. It then reads the digest
//! of the certificate chain of slot 0 with `GET_DIGESTS` and the chain itself
//! with `GET_CERTIFICATE`. It checks that the chain holds four certificates,
//! that its root hash is the hash of the first one, and that the digest is
//! the hash of the chain.
//!
//! The driver reports each certificate to the page, and checks that each
//! one but the first is issued and signed by the one before it. The first
//! certificate is issued by Caliptra's IDevID, which has no certificate in
//! the chain, so its signature is not checked.
//!
//! The driver then sends `CHALLENGE` and checks that the key of the leaf
//! certificate signed `CHALLENGE_AUTH`. The signature covers every request
//! and response from `GET_VERSION` to `CHALLENGE_AUTH`, without the signature
//! itself. The driver records them.
//!
//! The driver then reads the measurements with `GET_MEASUREMENTS`. The
//! responder has one measurement, whose value is a quote of Caliptra's PCRs.
//! The signed `MEASUREMENTS` response does not fit in one message, so the
//! driver reads it in chunks with `CHUNK_GET`. It checks that the key of the
//! leaf certificate signed the response, that the digest of the quote is the
//! hash of the PCRs and the nonce of the quote, and that the key of the FMC
//! alias certificate signed the quote.
//!
//! The driver then compares the measurements in the certificates and in the
//! quote with those of the images that the scenario booted
//! ([`crate::appraisal`]). OpenPRoT's host test does not do this.
//!
//! The driver then starts a session. It sends `KEY_EXCHANGE` with an ECDH
//! P-384 public key and checks that the key of the leaf certificate signed
//! `KEY_EXCHANGE_RSP`. It derives the handshake secrets from the shared
//! secret and the transcript, as the key schedule of SPDM 1.2 does, and
//! checks the `ResponderVerifyData` of the response. It sends `FINISH` in a
//! secured message, derives the data secrets, and sends `GET_MEASUREMENTS`
//! and `END_SESSION` in secured messages. A secured message is the payload
//! of an MCTP message of type 6: the session ID, a length, the ciphertext
//! and the tag, as the SPDM stack of the responder reads and writes it. It
//! has no sequence number field, and the plaintext is a length and the SPDM
//! message. The driver reports each secret that it derives, and each SPDM
//! message of the session both as it is and as the secured message.
//!
//! Then it sends two requests for a slot that has no chain,
//! `GET_CERTIFICATE` and `CHALLENGE`, and checks that the responder answers
//! each with an error. It checks that the responder still answers
//! `GET_VERSION`.
//!
//! Last, it reads the measurements again on a connection with a smaller
//! `DataTransferSize`, for which the signature of the response starts in one
//! chunk and ends in the next.
//!
//! The requests are written out byte by byte and the response fields are read
//! at fixed offsets, as in the host test.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use p384::elliptic_curve::point::AffineCoordinates;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha384, Sha512};

use super::{Driver, ScenarioFuture, BOOT_TIMEOUT_CYCLES};
use crate::appraisal::appraise;
use crate::host::{Direction, Host};
use crate::mctp::MctpHost;
use crate::x509::{self, SignatureCheck};

pub const DRIVER: Driver = Driver {
    name: "spdm",
    description: "SPDM requester over MCTP over I3C: negotiates a connection with the responder, reads its certificate chain, challenges it, reads its signed measurements and completes a session with it.",
    start,
};

/// The device's EID and the host's (`OWN_EID` and `HOST_EID` in OpenPRoT's
/// `product/caliptra_mcu/tests/mctp_i3c/ids.rs`).
const DEVICE_EID: u8 = 8;
const HOST_EID: u8 = 9;

/// The MCTP message type of SPDM (DSP0239).
const SPDM_MSG_TYPE: u8 = 5;

/// The MCTP message type of a secured message (DSP0239).
const SECURED_MSG_TYPE: u8 = 6;

/// Logged by the firmware's `spdm_responder.rs` once its listener is armed.
const READY: &str = "spdm responder: waiting for request";

/// SPDM version 1.0, which `GET_VERSION` and `VERSION` always use.
const SPDM_10: u8 = 0x10;
/// SPDM version 1.2, which the driver uses for every other message.
const SPDM_12: u8 = 0x12;

// Request and response codes (DSP0274).
const GET_DIGESTS: u8 = 0x81;
const GET_CERTIFICATE: u8 = 0x82;
const CHALLENGE: u8 = 0x83;
const GET_VERSION: u8 = 0x84;
const CHUNK_GET: u8 = 0x86;
const GET_MEASUREMENTS: u8 = 0xe0;
const GET_CAPABILITIES: u8 = 0xe1;
const NEGOTIATE_ALGORITHMS: u8 = 0xe3;
const KEY_EXCHANGE: u8 = 0xe4;
const FINISH: u8 = 0xe5;
const END_SESSION: u8 = 0xec;
const DIGESTS: u8 = 0x01;
const CERTIFICATE: u8 = 0x02;
const CHALLENGE_AUTH: u8 = 0x03;
const VERSION: u8 = 0x04;
const CHUNK_RESPONSE: u8 = 0x06;
const MEASUREMENTS: u8 = 0x60;
const CAPABILITIES: u8 = 0x61;
const ALGORITHMS: u8 = 0x63;
const KEY_EXCHANGE_RSP: u8 = 0x64;
const FINISH_RSP: u8 = 0x65;
const END_SESSION_ACK: u8 = 0x6c;
const ERROR: u8 = 0x7f;

/// The SPDM error code `InvalidRequest`.
const INVALID_REQUEST: u8 = 0x01;

/// The SPDM error code `UnexpectedRequest`.
const UNEXPECTED_REQUEST: u8 = 0x04;

/// The SPDM error code `LargeResponse`.
const LARGE_RESPONSE: u8 = 0x0f;

/// The `CERT_CAP` responder capability flag.
const CERT_CAP: u32 = 1 << 1;

/// The `CHAL_CAP` responder capability flag.
const CHAL_CAP: u32 = 1 << 2;

/// The value of the `MEAS_CAP` responder capability field for a responder
/// that signs its measurements.
const MEAS_CAP_SIGNED: u32 = 2 << 3;

/// The `ENCRYPT_CAP` capability flag of a requester or a responder.
const ENCRYPT_CAP: u32 = 1 << 6;

/// The `MAC_CAP` capability flag of a requester or a responder.
const MAC_CAP: u32 = 1 << 7;

/// The `KEY_EX_CAP` capability flag of a requester or a responder.
const KEY_EX_CAP: u32 = 1 << 9;

/// The `CHUNK_CAP` capability flag of a requester or a responder.
const CHUNK_CAP: u32 = 1 << 17;

/// The `ALIAS_CERT_CAP` responder capability flag.
const ALIAS_CERT_CAP: u32 = 1 << 18;

/// `MeasurementSpecification` bit for the DMTF measurement specification.
const DMTF_MEASUREMENT_SPEC: u8 = 1 << 0;

/// `MeasurementHashAlgo` bit for SHA-384.
const MEASUREMENT_HASH_SHA_384: u32 = 1 << 2;

/// Size in bytes of a SHA-384 hash.
const HASH_LEN: usize = 48;

/// Size in bytes of a nonce.
const NONCE_LEN: usize = 32;

/// Size in bytes of an ECDSA P-384 signature in SPDM: `r`, then `s`, of 48
/// bytes each.
const SIGNATURE_LEN: usize = 96;

/// Size in bytes of a `CHALLENGE_AUTH` with no measurement summary hash and
/// no opaque data: the header, the hash of the chain, the nonce, the opaque
/// data length and the signature.
const CHALLENGE_AUTH_LEN: usize = 4 + HASH_LEN + NONCE_LEN + 2 + SIGNATURE_LEN;

/// The version string of SPDM 1.2. The prefix of a message that an SPDM 1.2
/// endpoint signs starts with four copies of it.
const SIGNING_VERSION: &[u8; 16] = b"dmtf-spdm-v1.2.*";

/// Size in bytes of that prefix: the copies, zero bytes and then a string
/// that names the signed response.
const SIGNING_PREFIX_LEN: usize = 100;

/// The end of the prefix for `CHALLENGE_AUTH`.
const CHALLENGE_AUTH_CONTEXT: &[u8] = b"responder-challenge_auth signing";

/// The end of the prefix for `MEASUREMENTS`.
const MEASUREMENTS_CONTEXT: &[u8] = b"responder-measurements signing";

/// The index of the responder's measurement.
const MEASUREMENT_INDEX: u8 = 0xfd;

/// The `DMTFSpecMeasurementValueType` of the measurement: a freeform
/// manifest (4) that is not hashed (bit 7).
const MEASUREMENT_VALUE_TYPE: u8 = 0x84;

/// Size in bytes of the header of a measurement block: the index, the
/// measurement specification and the size of the measurement (2 bytes),
/// then the value type and the size of the value (2 bytes).
const MEASUREMENT_BLOCK_HEADER_LEN: usize = 7;

/// Number of PCRs in a quote, and the size in bytes of each.
const PCR_COUNT: usize = 32;
const PCR_LEN: usize = 48;

/// Size in bytes of a quote of Caliptra's PCRs: the PCRs, a nonce, a reset
/// counter (4 bytes) for each PCR, a digest (48 bytes) and an ECDSA P-384
/// signature.
const QUOTE_LEN: usize = PCR_COUNT * PCR_LEN + NONCE_LEN + PCR_COUNT * 4 + HASH_LEN + SIGNATURE_LEN;

/// Size in bytes of the header of an SPDM certificate chain: the length of
/// the chain (2 bytes) and a reserved field (2 bytes). The root hash follows
/// the header.
const CHAIN_HEADER_LEN: usize = 4;

/// The number of bytes of the chain that one `GET_CERTIFICATE` request asks
/// for.
const CERTIFICATE_PORTION: u16 = 500;

/// The certificates of the chain, in order: the LDevID, FMC alias and runtime
/// alias certificates of Caliptra, and the leaf certificate.
const CHAIN_CERTIFICATES: [&str; 4] = ["LDevID", "FMC alias", "runtime alias", "leaf"];

/// The `DataTransferSize` of the responder (`MAX_SPDM_MESSAGE` in its
/// `platform.rs`) and of this requester: the largest SPDM message that they
/// send or receive without chunks. It is also the `MaxSPDMmsgSize` of the
/// responder, which accepts no request in chunks.
const MAX_SPDM_MESSAGE: u32 = 1024;

/// The `MaxSPDMmsgSize` of this requester: the largest SPDM message that it
/// reads in chunks.
const MAX_LARGE_SPDM_MESSAGE: u32 = 4096;

/// A `DataTransferSize` for which the signature of the signed
/// `MEASUREMENTS` response starts in one chunk and ends in the next.
const SPLIT_SIGNATURE_TRANSFER_SIZE: u32 = 1000;

/// `BaseAsymAlgo` bit for ECDSA with NIST P-384.
const ECDSA_P384: u32 = 1 << 7;

/// `BaseHashAlgo` bit for SHA-384.
const SHA_384: u32 = 1 << 1;

/// The algorithm structures of `NEGOTIATE_ALGORITHMS` and `ALGORITHMS` for a
/// session: each is [AlgType][AlgCount][AlgSupported x2]. An `AlgCount` of
/// 0x20 is two bytes of fixed algorithms and no extended ones. The types are
/// DHE (2) with secp384r1, AEAD (3) with AES-256-GCM and key schedule (5)
/// with SPDM's.
const SESSION_ALGORITHMS: [u8; 12] = [
    2, 0x20, 0x10, 0x00, // DHE
    3, 0x20, 0x02, 0x00, // AEAD
    5, 0x20, 0x01, 0x00, // key schedule
];

/// The length of an ECDH P-384 public key in `ExchangeData`: the two
/// coordinates of the point.
const EXCHANGE_DATA_LEN: usize = 96;

/// The private ECDH key of the requester. It is fixed, as in the host test.
const ECDH_PRIVATE_KEY: [u8; 48] = [0x17; 48];

/// The `ReqSessionID` of the session that the driver starts.
const REQ_SESSION_ID: u16 = 0x5153;

/// The end of the prefix for `KEY_EXCHANGE_RSP`.
const KEY_EXCHANGE_RSP_CONTEXT: &[u8] = b"responder-key_exchange_rsp signing";

/// The version string in the labels of the key schedule of SPDM 1.2.
const KEY_SCHEDULE_VERSION: &[u8; 8] = b"spdm1.2 ";

/// The header of a secured message: [session ID x4][length x2]. The length
/// counts the ciphertext and the tag.
const SECURED_HEADER_LEN: usize = 6;

/// The length of an AES-256-GCM tag.
const TAG_LEN: usize = 16;

fn start(host: Host) -> ScenarioFuture {
    Box::pin(run(host))
}

fn code_name(code: u8) -> String {
    match code {
        GET_DIGESTS => "GET_DIGESTS".into(),
        GET_CERTIFICATE => "GET_CERTIFICATE".into(),
        CHALLENGE => "CHALLENGE".into(),
        GET_VERSION => "GET_VERSION".into(),
        CHUNK_GET => "CHUNK_GET".into(),
        GET_MEASUREMENTS => "GET_MEASUREMENTS".into(),
        GET_CAPABILITIES => "GET_CAPABILITIES".into(),
        NEGOTIATE_ALGORITHMS => "NEGOTIATE_ALGORITHMS".into(),
        KEY_EXCHANGE => "KEY_EXCHANGE".into(),
        FINISH => "FINISH".into(),
        END_SESSION => "END_SESSION".into(),
        DIGESTS => "DIGESTS".into(),
        CERTIFICATE => "CERTIFICATE".into(),
        CHALLENGE_AUTH => "CHALLENGE_AUTH".into(),
        VERSION => "VERSION".into(),
        CHUNK_RESPONSE => "CHUNK_RESPONSE".into(),
        MEASUREMENTS => "MEASUREMENTS".into(),
        CAPABILITIES => "CAPABILITIES".into(),
        ALGORITHMS => "ALGORITHMS".into(),
        KEY_EXCHANGE_RSP => "KEY_EXCHANGE_RSP".into(),
        FINISH_RSP => "FINISH_RSP".into(),
        END_SESSION_ACK => "END_SESSION_ACK".into(),
        ERROR => "ERROR".into(),
        other => format!("code 0x{other:02x}"),
    }
}

/// Fails with `what` and the two values unless they are equal.
fn expect_eq<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:x?}, expected {want:x?}"))
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Splits `der`, a concatenation of DER-encoded certificates, into the
/// certificates. Each must be a SEQUENCE with a two-byte length.
fn certificates(mut der: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut certificates = Vec::new();
    while !der.is_empty() {
        if der.len() < 4 || der[..2] != [0x30, 0x82] {
            return Err(format!(
                "certificate {} does not start with a SEQUENCE and a two-byte length",
                certificates.len()
            ));
        }
        let len = 4 + usize::from(u16::from_be_bytes([der[2], der[3]]));
        if len > der.len() {
            return Err(format!(
                "certificate {} ends after the chain",
                certificates.len()
            ));
        }
        let (certificate, rest) = der.split_at(len);
        certificates.push(certificate);
        der = rest;
    }
    Ok(certificates)
}

/// The message that an SPDM 1.2 responder signs for a response: the prefix
/// that ends with `context`, then the hash of `transcript`.
fn signed_message(context: &[u8], transcript: &[u8]) -> Vec<u8> {
    let mut message = SIGNING_VERSION.repeat(4);
    message.resize(SIGNING_PREFIX_LEN - context.len(), 0);
    message.extend_from_slice(context);
    message.extend_from_slice(&Sha384::digest(transcript));
    message
}

/// The bytes of `nonce` in the order in which the emulated Caliptra hashes
/// them for a quote: the 4-byte words in order, with the bytes of each word
/// reversed. Caliptra on the FPGA hashes the words from the last to the
/// first.
fn quote_hashed_nonce(nonce: &[u8]) -> Vec<u8> {
    nonce
        .chunks(4)
        .flat_map(|word| word.iter().rev())
        .copied()
        .collect()
}

/// HMAC-SHA-384 of `data` with `key`.
fn hmac(key: &[u8], data: &[u8]) -> [u8; HASH_LEN] {
    // The block of SHA-384 is 128 bytes. A longer key is hashed first.
    let mut block = [0u8; 128];
    if key.len() > block.len() {
        block[..HASH_LEN].copy_from_slice(&Sha384::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Sha384::new()
        .chain_update(block.map(|byte| byte ^ 0x36))
        .chain_update(data)
        .finalize();
    Sha384::new()
        .chain_update(block.map(|byte| byte ^ 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// A secret of the key schedule of SPDM 1.2: HKDF-Expand of `secret` with
/// the `BinConcat` of the length `len`, the version string, `label` and
/// `context`. `len` is at most the size of a hash, so the output is one
/// block of HKDF.
fn derive(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let length = (len as u16).to_le_bytes();
    let info = [&length[..], KEY_SCHEDULE_VERSION, label, context, &[1]].concat();
    hmac(secret, &info)[..len.min(HASH_LEN)].to_vec()
}

/// The AES-256-GCM cipher and the IV for message number `sequence` of the
/// major secret `secret`. The sequence number is XORed, little-endian, into
/// the first bytes of the IV.
fn cipher_and_iv(secret: &[u8], sequence: u64) -> (Aes256Gcm, [u8; 12]) {
    let key = derive(secret, b"key", &[], 32);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&derive(secret, b"iv", &[], 12));
    for (byte, sequence_byte) in iv.iter_mut().zip(sequence.to_le_bytes()) {
        *byte ^= sequence_byte;
    }
    (Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key)), iv)
}

/// The requester's keys for one phase of a session: the major secret and the
/// sequence number of each direction.
struct SessionKeys {
    /// The phase, for the page: "handshake" or "data".
    phase: &'static str,
    /// The session ID as it is sent: `ReqSessionID`, then `RspSessionID`.
    id: [u8; 4],
    request_secret: Vec<u8>,
    response_secret: Vec<u8>,
    request_sequence: u64,
    response_sequence: u64,
}

impl SessionKeys {
    fn new(
        phase: &'static str,
        id: [u8; 4],
        request_secret: Vec<u8>,
        response_secret: Vec<u8>,
    ) -> Self {
        Self {
            phase,
            id,
            request_secret,
            response_secret,
            request_sequence: 0,
            response_sequence: 0,
        }
    }

    /// The secured message for the SPDM request `request`:
    /// [session ID x4][length x2][ciphertext][tag x16]. The plaintext is
    /// [application data length x2][request]. The additional data is the
    /// session ID and the length.
    fn seal(&mut self, request: &[u8]) -> Result<Vec<u8>, String> {
        let mut plaintext = (request.len() as u16).to_le_bytes().to_vec();
        plaintext.extend_from_slice(request);
        let mut message = self.id.to_vec();
        message.extend_from_slice(&((plaintext.len() + TAG_LEN) as u16).to_le_bytes());
        let (cipher, iv) = cipher_and_iv(&self.request_secret, self.request_sequence);
        self.request_sequence += 1;
        let payload = Payload {
            msg: &plaintext,
            aad: &message,
        };
        // The ciphertext, then the tag.
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&iv), payload)
            .map_err(|_| "the request does not encrypt")?;
        message.extend_from_slice(&ciphertext);
        Ok(message)
    }

    /// The SPDM response in the secured message `message`, for the next
    /// sequence number of the responder. Fails if the message is malformed
    /// or is not authentic.
    fn open(&mut self, message: &[u8]) -> Result<Vec<u8>, String> {
        let response = self.decrypt(message)?;
        self.response_sequence += 1;
        Ok(response)
    }

    /// The SPDM response in the secured message `message`, for the next
    /// sequence number of the responder. It does not count the message.
    fn decrypt(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        if message.len() < SECURED_HEADER_LEN + TAG_LEN {
            return Err(format!("secured message of {} bytes", message.len()));
        }
        let (header, ciphertext) = message.split_at(SECURED_HEADER_LEN);
        expect_eq(
            "session ID of the secured message",
            &header[..4],
            &self.id[..],
        )?;
        expect_eq(
            "length of the secured message",
            usize::from(u16_at(header, 4)),
            ciphertext.len(),
        )?;
        let (cipher, iv) = cipher_and_iv(&self.response_secret, self.response_sequence);
        let payload = Payload {
            msg: ciphertext,
            aad: header,
        };
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&iv), payload)
            .map_err(|_| "the secured message is not authentic")?;
        if plaintext.len() < 2 || usize::from(u16_at(&plaintext, 0)) != plaintext.len() - 2 {
            return Err("the application data length of the secured message is wrong".into());
        }
        Ok(plaintext[2..].to_vec())
    }
}

/// Fails unless `response` has the version and code in `want` and at least
/// `min_len` bytes.
fn expect_response(response: &[u8], want: [u8; 2], min_len: usize) -> Result<(), String> {
    if response.len() < min_len.max(2) {
        return Err(format!(
            "{} response of {} bytes, expected at least {min_len}",
            code_name(want[1]),
            response.len()
        ));
    }
    if response[..2] != want {
        return Err(format!(
            "expected {} with version 0x{:02x}, got {} with version 0x{:02x}",
            code_name(want[1]),
            want[0],
            code_name(response[1]),
            response[0]
        ));
    }
    Ok(())
}

struct Requester {
    host: Host,
    mctp: MctpHost,
    /// The requests and responses from the last `GET_VERSION` request on.
    /// An exchange whose response is an error is left out.
    transcript: Vec<u8>,
}

impl Requester {
    /// Sends one SPDM request and returns the response. Records both in the
    /// transcript, unless the response is an error. Fails unless the response
    /// has the version and code in `want` and at least `min_len` bytes.
    async fn exchange(
        &mut self,
        request: &[u8],
        want: [u8; 2],
        min_len: usize,
    ) -> Result<Vec<u8>, String> {
        let response = self.send(request).await?;
        expect_response(&response, want, min_len)?;
        Ok(response)
    }

    /// Sends one SPDM request and returns the response, which has at least
    /// two bytes. Records both in the transcript, unless the response is an
    /// error.
    async fn send(&mut self, request: &[u8]) -> Result<Vec<u8>, String> {
        self.host
            .message(Direction::Tx, "SPDM", &code_name(request[1]), request);
        let response = self.mctp.request(SPDM_MSG_TYPE, request).await?;
        let name = response
            .get(1)
            .map_or("empty".into(), |&code| code_name(code));
        self.host.message(Direction::Rx, "SPDM", &name, &response);
        if response.len() < 2 {
            return Err(format!("SPDM response of {} bytes", response.len()));
        }
        if response[1] != ERROR {
            self.transcript.extend_from_slice(request);
            self.transcript.extend_from_slice(&response);
        }
        Ok(response)
    }

    /// Sends one SPDM request in a secured message with `keys` and returns
    /// the SPDM response, which the responder sends in a secured message.
    /// Reports each SPDM message and each secured message. Fails unless the
    /// response has the version and code in `want` and at least `min_len`
    /// bytes, or if the secured response is still authentic with its last
    /// byte changed.
    async fn exchange_secured(
        &mut self,
        keys: &mut SessionKeys,
        request: &[u8],
        want: [u8; 2],
        min_len: usize,
    ) -> Result<Vec<u8>, String> {
        let phase = keys.phase;
        let name = code_name(request[1]);
        self.host.message(
            Direction::Tx,
            "SPDM",
            &format!("{name}, before encryption"),
            request,
        );
        let sequence = keys.request_sequence;
        let message = keys.seal(request)?;
        self.host.message(
            Direction::Tx,
            "Secured message",
            &format!("with the request {phase} key, sequence number {sequence}"),
            &message,
        );
        let reply = self.mctp.request(SECURED_MSG_TYPE, &message).await?;
        let sequence = keys.response_sequence;
        self.host.message(
            Direction::Rx,
            "Secured message",
            &format!("with the response {phase} key, sequence number {sequence}"),
            &reply,
        );
        let mut other = reply.clone();
        if let Some(last) = other.last_mut() {
            *last ^= 1;
        }
        if keys.decrypt(&other).is_ok() {
            return Err("the secured message is authentic with another tag".into());
        }
        let response = keys.open(&reply)?;
        let name = response
            .get(1)
            .map_or("empty".into(), |&code| code_name(code));
        self.host.message(
            Direction::Rx,
            "SPDM",
            &format!("{name}, decrypted"),
            &response,
        );
        expect_response(&response, want, min_len)?;
        Ok(response)
    }

    /// Sends one SPDM request and returns the response. If the responder
    /// answers that the response is large, reads the response with
    /// `CHUNK_GET` requests and returns the size of each chunk with it. The
    /// list of sizes is empty for a response that is not large. Fails unless
    /// the response has the version and code in `want` and at least
    /// `min_len` bytes.
    async fn exchange_large(
        &mut self,
        request: &[u8],
        want: [u8; 2],
        min_len: usize,
    ) -> Result<(Vec<u8>, Vec<usize>), String> {
        let response = self.send(request).await?;
        if response[1] != ERROR || response.get(2) != Some(&LARGE_RESPONSE) {
            expect_response(&response, want, min_len)?;
            return Ok((response, Vec::new()));
        }
        // ERROR for a large response:
        // [version][code][error code][error data][handle]
        expect_eq("ERROR length for a large response", response.len(), 5)?;
        expect_eq("error data for a large response", response[3], 0)?;
        let handle = response[4];
        let name = code_name(want[1]);

        let mut large = Vec::new();
        let mut sizes = Vec::new();
        let mut size = 0;
        for sequence in 0u16.. {
            // CHUNK_GET: [version][code][param1][handle][ChunkSeqNo x2]
            let mut request = vec![SPDM_12, CHUNK_GET, 0, handle];
            request.extend_from_slice(&sequence.to_le_bytes());
            let response = self
                .exchange(&request, [SPDM_12, CHUNK_RESPONSE], 12)
                .await?;
            // CHUNK_RESPONSE: [version][code][param1 = attributes][handle]
            // [ChunkSeqNo x2][reserved x2][ChunkSize x4]
            // [LargeMessageSize x4, in the first chunk only][chunk]
            expect_eq("CHUNK_RESPONSE handle", response[3], handle)?;
            expect_eq("ChunkSeqNo", u16_at(&response, 4), sequence)?;
            let chunk = if sequence == 0 {
                expect_response(&response, [SPDM_12, CHUNK_RESPONSE], 16)?;
                size = u32_at(&response, 12) as usize;
                &response[16..]
            } else {
                &response[12..]
            };
            expect_eq("ChunkSize", u32_at(&response, 8) as usize, chunk.len())?;
            large.extend_from_slice(chunk);
            sizes.push(chunk.len());
            self.host.progress(&name, large.len().min(size), size);
            // Bit 0 of the attributes marks the last chunk.
            let last = response[2] & 1 == 1;
            expect_eq("last chunk attribute", last, large.len() == size)?;
            if last {
                expect_response(&large, want, min_len)?;
                return Ok((large, sizes));
            }
            if large.len() > size {
                return Err("the chunks are longer than the response".into());
            }
        }
        Err("the responder sent 65536 chunks".into())
    }

    /// Sends `GET_CAPABILITIES` with `data_transfer_size` and returns the
    /// response.
    async fn get_capabilities(&mut self, data_transfer_size: u32) -> Result<Vec<u8>, String> {
        // GET_CAPABILITIES of SPDM 1.2:
        // [version][code][param1][param2][reserved][CTExponent][reserved x2]
        // [Flags x4][DataTransferSize x4][MaxSPDMmsgSize x4]
        let mut request = vec![SPDM_12, GET_CAPABILITIES, 0, 0, 0, 0, 0, 0];
        let flags = ENCRYPT_CAP | MAC_CAP | KEY_EX_CAP | CHUNK_CAP;
        request.extend_from_slice(&flags.to_le_bytes());
        request.extend_from_slice(&data_transfer_size.to_le_bytes());
        request.extend_from_slice(&MAX_LARGE_SPDM_MESSAGE.to_le_bytes());
        self.exchange(&request, [SPDM_12, CAPABILITIES], 20).await
    }

    /// Sends `NEGOTIATE_ALGORITHMS` and returns the response.
    async fn negotiate_algorithms(&mut self) -> Result<Vec<u8>, String> {
        // NEGOTIATE_ALGORITHMS of SPDM 1.2 with the three algorithm
        // structures of a session:
        // [version][code][param1 = structures][param2][Length x2]
        // [MeasurementSpecification][OtherParamsSupport][BaseAsymAlgo x4]
        // [BaseHashAlgo x4][reserved x12][ExtAsymCount][ExtHashCount]
        // [reserved x2][structures]
        let mut request = vec![
            SPDM_12,
            NEGOTIATE_ALGORITHMS,
            3,
            0,
            44,
            0,
            DMTF_MEASUREMENT_SPEC,
            0,
        ];
        request.extend_from_slice(&ECDSA_P384.to_le_bytes());
        request.extend_from_slice(&SHA_384.to_le_bytes());
        request.extend_from_slice(&[0; 16]);
        request.extend_from_slice(&SESSION_ALGORITHMS);
        self.exchange(&request, [SPDM_12, ALGORITHMS], 20).await
    }

    /// Sends `GET_MEASUREMENTS` for every measurement with a signature, with
    /// `nonce`, and reads the response in chunks. Returns the request, the
    /// response and the size of each chunk.
    async fn get_signed_measurements(
        &mut self,
        nonce: &[u8; NONCE_LEN],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<usize>), String> {
        // GET_MEASUREMENTS: [version][code][param1 = attributes]
        // [param2 = operation][Nonce x32][SlotIDParam]. Bit 0 of the
        // attributes asks for a signature; operation 0xff asks for every
        // measurement.
        let mut request = vec![SPDM_12, GET_MEASUREMENTS, 0x01, 0xff];
        request.extend_from_slice(nonce);
        request.push(0);
        let (response, chunks) = self
            .exchange_large(&request, [SPDM_12, MEASUREMENTS], 8)
            .await?;
        Ok((request, response, chunks))
    }

    /// Sends `GET_VERSION` and returns the versions that the responder
    /// supports, each as one byte (major in the high four bits, minor in the
    /// low four).
    async fn get_version(&mut self) -> Result<Vec<u8>, String> {
        self.transcript.clear();
        let response = self
            .exchange(&[SPDM_10, GET_VERSION, 0, 0], [SPDM_10, VERSION], 6)
            .await?;
        // [version][code][param1][param2][reserved][count][entries...]
        let count = usize::from(response[5]);
        expect_eq("VERSION length", response.len(), 6 + 2 * count)?;
        // Each entry is 16 bits, little-endian. The high byte has the major
        // version in its high four bits and the minor in its low four.
        let versions: Vec<u8> = response[6..].chunks(2).map(|entry| entry[1]).collect();
        let list: Vec<String> = versions
            .iter()
            .map(|v| format!("{}.{}", v >> 4, v & 0x0f))
            .collect();
        self.host
            .note(format!("The responder supports SPDM {}.", list.join(", ")));
        Ok(versions)
    }

    /// Reads the certificate chain of `slot` with `GET_CERTIFICATE` requests
    /// and returns it in the SPDM format: the header, the root hash and the
    /// certificates.
    async fn get_certificate_chain(&mut self, slot: u8) -> Result<Vec<u8>, String> {
        let mut chain = Vec::new();
        loop {
            // [version][code][slot][param2][Offset x2][Length x2]
            let offset = u16::try_from(chain.len())
                .map_err(|_| "the certificate chain is longer than 65535 bytes")?;
            let mut request = vec![SPDM_12, GET_CERTIFICATE, slot, 0];
            request.extend_from_slice(&offset.to_le_bytes());
            request.extend_from_slice(&CERTIFICATE_PORTION.to_le_bytes());
            let response = self.exchange(&request, [SPDM_12, CERTIFICATE], 8).await?;
            // [version][code][slot][param2][PortionLength x2]
            // [RemainderLength x2][portion...]
            expect_eq("CERTIFICATE slot", response[2], slot)?;
            let portion = usize::from(u16_at(&response, 4));
            let remainder = u16_at(&response, 6);
            expect_eq("CERTIFICATE length", response.len(), 8 + portion)?;
            if portion == 0 {
                return Err("the CERTIFICATE portion is empty".into());
            }
            if portion != usize::from(CERTIFICATE_PORTION) && remainder != 0 {
                return Err("the CERTIFICATE portion is short before the end of the chain".into());
            }
            chain.extend_from_slice(&response[8..]);
            if remainder == 0 {
                return Ok(chain);
            }
        }
    }
}

async fn run(host: Host) -> Result<(), String> {
    host.step("Boot Caliptra and the MCU ROM");
    host.wait_for_boot(BOOT_TIMEOUT_CYCLES).await?;

    // The responder's listener must be armed before the request arrives.
    host.step("Start the SPDM responder");
    host.wait_for_log(READY, BOOT_TIMEOUT_CYCLES).await?;
    let mut requester = Requester {
        mctp: MctpHost::new(&host, HOST_EID, DEVICE_EID)?,
        host: host.clone(),
        transcript: Vec::new(),
    };

    host.step("GET_VERSION");
    let versions = requester.get_version().await?;
    if !versions.contains(&SPDM_12) {
        return Err("the responder does not list SPDM 1.2".into());
    }

    // CAPABILITIES: [version][code][param1][param2][reserved][CTExponent]
    // [reserved x2][Flags x4][DataTransferSize x4][MaxSPDMmsgSize x4]
    host.step("GET_CAPABILITIES");
    let response = requester.get_capabilities(MAX_SPDM_MESSAGE).await?;
    expect_eq("CAPABILITIES length", response.len(), 20)?;
    expect_eq(
        "responder capability flags",
        u32_at(&response, 8),
        CERT_CAP
            | CHAL_CAP
            | MEAS_CAP_SIGNED
            | ENCRYPT_CAP
            | MAC_CAP
            | KEY_EX_CAP
            | CHUNK_CAP
            | ALIAS_CERT_CAP,
    )?;
    expect_eq("DataTransferSize", u32_at(&response, 12), MAX_SPDM_MESSAGE)?;
    expect_eq("MaxSPDMmsgSize", u32_at(&response, 16), MAX_SPDM_MESSAGE)?;
    host.note(format!(
        "The capability flags are CERT_CAP, CHAL_CAP, MEAS_CAP (signed), CHUNK_CAP and ALIAS_CERT_CAP, and for sessions KEY_EX_CAP, ENCRYPT_CAP and MAC_CAP. Messages of up to {MAX_SPDM_MESSAGE} bytes go without chunks. The responder accepts no larger request, and sends a larger response in chunks."
    ));

    host.step("NEGOTIATE_ALGORITHMS");
    let response = requester.negotiate_algorithms().await?;
    // ALGORITHMS:
    // [version][code][param1 = structures][param2][Length x2]
    // [MeasurementSpecificationSel][OtherParamsSelection]
    // [MeasurementHashAlgo x4][BaseAsymSel x4][BaseHashSel x4][reserved x12]
    // [ExtAsymSelCount][ExtHashSelCount][reserved x2][structures]
    expect_eq(
        "ALGORITHMS length",
        usize::from(u16::from_le_bytes([response[4], response[5]])),
        response.len(),
    )?;
    expect_eq(
        "MeasurementSpecificationSel",
        response[6],
        DMTF_MEASUREMENT_SPEC,
    )?;
    expect_eq(
        "MeasurementHashAlgo",
        u32_at(&response, 8),
        MEASUREMENT_HASH_SHA_384,
    )?;
    expect_eq("BaseAsymSel", u32_at(&response, 12), ECDSA_P384)?;
    expect_eq("BaseHashSel", u32_at(&response, 16), SHA_384)?;
    expect_eq("algorithm structures", response[2], 3)?;
    expect_eq(
        "session algorithms",
        response.get(36..).unwrap_or_default(),
        &SESSION_ALGORITHMS[..],
    )?;
    host.note(
        "The responder selected ECDSA P-384 and SHA-384, the DMTF measurement specification and SHA-384 for measurements.",
    );
    host.note("For sessions it selected ECDH on P-384, AES-256-GCM and the key schedule of SPDM.");
    // The signature of `MEASUREMENTS` covers these three exchanges.
    let vca = requester.transcript.clone();

    // DIGESTS: [version][code][param1][param2 = slot mask][digest per slot]
    host.step("GET_DIGESTS");
    let response = requester
        .exchange(&[SPDM_12, GET_DIGESTS, 0, 0], [SPDM_12, DIGESTS], 4)
        .await?;
    expect_eq("DIGESTS slot mask", response[3], 0x01)?;
    expect_eq("DIGESTS length", response.len(), 4 + HASH_LEN)?;
    let digest = response[4..].to_vec();
    host.note("Slot 0 is the only slot with a certificate chain.");

    // The chain: [Length x2][reserved x2][root hash][certificates...]
    host.step("GET_CERTIFICATE");
    let chain = requester.get_certificate_chain(0).await?;
    if chain.len() < CHAIN_HEADER_LEN + HASH_LEN {
        return Err(format!("certificate chain of {} bytes", chain.len()));
    }
    expect_eq(
        "length in the chain header",
        usize::from(u16_at(&chain, 0)),
        chain.len(),
    )?;
    expect_eq("reserved field of the chain header", u16_at(&chain, 2), 0)?;
    host.note(format!(
        "Slot 0 has a certificate chain of {} bytes.",
        chain.len()
    ));

    host.step("Check the certificate chain");
    let (root_hash, der) = chain[CHAIN_HEADER_LEN..].split_at(HASH_LEN);
    let certificates = certificates(der)?;
    expect_eq(
        "certificates in the chain",
        certificates.len(),
        CHAIN_CERTIFICATES.len(),
    )?;
    if root_hash != Sha384::digest(certificates[0]).as_slice() {
        return Err("the root hash is not the hash of the first certificate".into());
    }
    host.note("The root hash is the SHA-384 hash of the first certificate.");
    if digest != Sha384::digest(&chain).as_slice() {
        return Err("the digest is not the hash of the chain".into());
    }
    host.note("The digest from GET_DIGESTS is the SHA-384 hash of the chain.");

    // Each certificate but the first is issued by the one before it.
    let mut issuer: Option<(&str, &[u8], x509::CertificateInfo)> = None;
    let mut described = Vec::new();
    for (name, der) in CHAIN_CERTIFICATES.iter().zip(&certificates) {
        let mut info = x509::describe(der).map_err(|e| format!("{name} certificate: {e}"))?;
        info.signature_check = match &issuer {
            Some((issuer_name, issuer_der, issuer_info)) => {
                if info.issuer != issuer_info.subject {
                    return Err(format!(
                        "the issuer of the {name} certificate is not the subject of the {issuer_name} certificate"
                    ));
                }
                if !x509::signed_by(der, issuer_der)? {
                    return Err(format!(
                        "the signature of the {name} certificate does not verify with the key of the {issuer_name} certificate"
                    ));
                }
                SignatureCheck {
                    verified: true,
                    text: format!("Verifies with the key of the {issuer_name} certificate."),
                }
            }
            None => {
                host.note(format!(
                    "The chain starts at the {name} certificate. Its issuer, {}, has no certificate in the chain.",
                    info.issuer_common_name().unwrap_or("which has no common name")
                ));
                SignatureCheck {
                    verified: false,
                    text: "Not checked: the issuer has no certificate in the chain.".into(),
                }
            }
        };
        host.certificate(name, info.clone());
        described.push((*name, info.clone()));
        issuer = Some((name, der, info));
    }
    host.note("Each certificate after the first is signed by the one before it.");

    // CHALLENGE: [version][code][slot][measurement summary hash type]
    // [nonce x32]. The nonce is fixed, as in the host test. Its bytes
    // differ, so that the check of the quote's digest depends on the order
    // in which Caliptra hashes them.
    host.step("CHALLENGE");
    let nonce: [u8; NONCE_LEN] = std::array::from_fn(|i| 0x5a ^ i as u8);
    let mut request = vec![SPDM_12, CHALLENGE, 0, 0];
    request.extend_from_slice(&nonce);
    let response = requester
        .exchange(&request, [SPDM_12, CHALLENGE_AUTH], CHALLENGE_AUTH_LEN)
        .await?;
    // CHALLENGE_AUTH: [version][code][param1 = slot][param2 = slot mask]
    // [CertChainHash x48][Nonce x32][OpaqueDataLength x2][Signature x96].
    // It has no measurement summary hash, because the request asked for
    // none.
    expect_eq("CHALLENGE_AUTH length", response.len(), CHALLENGE_AUTH_LEN)?;
    expect_eq("CHALLENGE_AUTH slot", response[2] & 0x0f, 0)?;
    expect_eq("CHALLENGE_AUTH slot mask", response[3], 0x01)?;
    if response[4..4 + HASH_LEN] != digest {
        return Err("CertChainHash is not the digest of the chain".into());
    }
    let responder_nonce = &response[4 + HASH_LEN..4 + HASH_LEN + NONCE_LEN];
    if responder_nonce == [0; NONCE_LEN] || responder_nonce == nonce {
        return Err("the responder's nonce is zero or the requester's nonce".into());
    }
    expect_eq(
        "OpaqueDataLength",
        u16_at(&response, 4 + HASH_LEN + NONCE_LEN),
        0,
    )?;
    host.note("CHALLENGE_AUTH has the digest of the chain and a nonce of the responder's.");

    // The responder signs a prefix, then the hash of every request and
    // response of the connection up to the signature.
    host.step("Check the CHALLENGE_AUTH signature");
    let signature = &response[CHALLENGE_AUTH_LEN - SIGNATURE_LEN..];
    let signed_len = requester.transcript.len() - SIGNATURE_LEN;
    let transcript = &requester.transcript[..signed_len];
    let (leaf_name, leaf) = (CHAIN_CERTIFICATES[3], certificates[3]);
    if !x509::key_signed(
        leaf,
        &signed_message(CHALLENGE_AUTH_CONTEXT, transcript),
        signature,
    )? {
        return Err(format!(
            "the key of the {leaf_name} certificate did not sign CHALLENGE_AUTH"
        ));
    }
    host.note(format!(
        "The key of the {leaf_name} certificate signed CHALLENGE_AUTH. The signature covers the {signed_len} bytes of requests and responses from GET_VERSION to CHALLENGE_AUTH, without the signature."
    ));
    let mut other = transcript.to_vec();
    other[signed_len - 1] ^= 1;
    if x509::key_signed(
        leaf,
        &signed_message(CHALLENGE_AUTH_CONTEXT, &other),
        signature,
    )? {
        return Err("the signature verifies for another transcript".into());
    }
    host.note("The signature does not verify when the last of those bytes differs.");

    // GET_MEASUREMENTS: [version][code][param1 = attributes]
    // [param2 = operation]. Operation 0 asks for the number of measurements.
    host.step("GET_MEASUREMENTS for the number of measurements");
    let count_request = [SPDM_12, GET_MEASUREMENTS, 0, 0];
    let count_response = requester
        .exchange(&count_request, [SPDM_12, MEASUREMENTS], 8)
        .await?;
    // MEASUREMENTS: [version][code][param1][param2][NumberOfBlocks]
    // [MeasurementRecordLength x3][MeasurementRecord][Nonce x32]
    // [OpaqueDataLength x2][Signature x96, if the request asked for one]
    expect_eq("number of measurements", count_response[2], 1)?;
    expect_eq(
        "NumberOfBlocks and MeasurementRecordLength",
        &count_response[4..8],
        &[0; 4][..],
    )?;
    expect_eq(
        "MEASUREMENTS length",
        count_response.len(),
        8 + NONCE_LEN + 2,
    )?;
    host.note("The responder has one measurement.");

    host.step("GET_MEASUREMENTS with a signature");
    let (request, response, chunks) = requester.get_signed_measurements(&nonce).await?;
    if chunks.len() < 2 {
        return Err("MEASUREMENTS is not sent in chunks".into());
    }
    host.note(format!(
        "The responder answered LargeResponse, and the driver read MEASUREMENTS of {} bytes with {} CHUNK_GET requests, in chunks of {chunks:?} bytes.",
        response.len(),
        chunks.len()
    ));
    expect_eq("MEASUREMENTS slot", response[3] & 0x0f, 0)?;
    expect_eq("NumberOfBlocks", response[4], 1)?;
    let record_len = MEASUREMENT_BLOCK_HEADER_LEN + QUOTE_LEN;
    expect_eq(
        "MeasurementRecordLength",
        u32_at(&response, 4) as usize >> 8,
        record_len,
    )?;
    expect_eq(
        "MEASUREMENTS length",
        response.len(),
        8 + record_len + NONCE_LEN + 2 + SIGNATURE_LEN,
    )?;
    // The measurement block: [Index][MeasurementSpecification]
    // [MeasurementSize x2][value type][value size x2][value]
    let (block, rest) = response[8..].split_at(record_len);
    expect_eq("measurement index", block[0], MEASUREMENT_INDEX)?;
    expect_eq("MeasurementSpecification", block[1], DMTF_MEASUREMENT_SPEC)?;
    expect_eq(
        "MeasurementSize",
        usize::from(u16_at(block, 2)),
        3 + QUOTE_LEN,
    )?;
    expect_eq("measurement value type", block[4], MEASUREMENT_VALUE_TYPE)?;
    expect_eq(
        "measurement value size",
        usize::from(u16_at(block, 5)),
        QUOTE_LEN,
    )?;
    let quote = &block[MEASUREMENT_BLOCK_HEADER_LEN..];
    let responder_nonce = &rest[..NONCE_LEN];
    if responder_nonce == [0; NONCE_LEN] || responder_nonce == nonce {
        return Err("the responder's nonce is zero or the requester's nonce".into());
    }
    expect_eq("OpaqueDataLength", u16_at(rest, NONCE_LEN), 0)?;
    host.note(format!(
        "Measurement 0x{MEASUREMENT_INDEX:02x} is a freeform manifest of {QUOTE_LEN} bytes: a quote of Caliptra's PCRs."
    ));

    // The responder signs a prefix, then the hash of the three exchanges
    // that negotiate the connection and of every `GET_MEASUREMENTS` request
    // and `MEASUREMENTS` response since the last request of another kind,
    // up to the signature. The `ERROR` response, the `CHUNK_GET` requests
    // and the headers of their responses are not part of it.
    host.step("Check the MEASUREMENTS signature");
    let signature_start = response.len() - SIGNATURE_LEN;
    let signature = &response[signature_start..];
    let mut transcript = vca.clone();
    transcript.extend_from_slice(&count_request);
    transcript.extend_from_slice(&count_response);
    transcript.extend_from_slice(&request);
    transcript.extend_from_slice(&response[..signature_start]);
    if !x509::key_signed(
        leaf,
        &signed_message(MEASUREMENTS_CONTEXT, &transcript),
        signature,
    )? {
        return Err(format!(
            "the key of the {leaf_name} certificate did not sign MEASUREMENTS"
        ));
    }
    host.note(format!(
        "The key of the {leaf_name} certificate signed MEASUREMENTS. The signature covers GET_VERSION to ALGORITHMS and the two GET_MEASUREMENTS exchanges, {} bytes, without the signature.",
        transcript.len()
    ));
    if x509::key_signed(
        leaf,
        &signed_message(MEASUREMENTS_CONTEXT, &transcript[..transcript.len() - 1]),
        signature,
    )? {
        return Err("the signature verifies for another transcript".into());
    }
    host.note("The signature does not verify without the last of those bytes.");

    // The quote: [PCRs x1536][nonce x32][reset counters x128][digest x48]
    // [signature x96]. The digest is the first 48 bytes of the SHA-512 hash
    // of the PCRs and the nonce. The FMC alias key signs the digest.
    host.step("Check the quote of the PCRs");
    let (pcrs, rest) = quote.split_at(PCR_COUNT * PCR_LEN);
    let (quote_nonce, rest) = rest.split_at(NONCE_LEN);
    expect_eq("nonce of the quote", quote_nonce, &nonce[..])?;
    let (quote_digest, quote_signature) = rest[PCR_COUNT * 4..].split_at(HASH_LEN);
    let set = pcrs
        .chunks(PCR_LEN)
        .filter(|pcr| pcr.iter().any(|byte| *byte != 0))
        .count();
    if set == 0 {
        return Err("every PCR in the quote is zero".into());
    }
    host.note(format!(
        "The quote has {PCR_COUNT} PCRs, of which {set} are not zero."
    ));
    let hashed = Sha512::digest([pcrs, &quote_hashed_nonce(quote_nonce)].concat());
    if quote_digest != &hashed[..HASH_LEN] {
        return Err("the digest of the quote is not the hash of the PCRs and the nonce".into());
    }
    host.note("The digest of the quote is the first 48 bytes of the SHA-512 hash of the PCRs and the nonce.");
    let (fmc_alias_name, fmc_alias) = (CHAIN_CERTIFICATES[1], certificates[1]);
    if !x509::key_signed_digest(fmc_alias, quote_digest, quote_signature)? {
        return Err(format!(
            "the key of the {fmc_alias_name} certificate did not sign the quote"
        ));
    }
    if x509::key_signed_digest(leaf, quote_digest, quote_signature)? {
        return Err(format!(
            "the key of the {leaf_name} certificate signed the quote"
        ));
    }
    host.note(format!(
        "The key of the {fmc_alias_name} certificate signed the digest of the quote."
    ));

    // The signatures show that the certificates and the quote come from one
    // Caliptra. Its measurements say what it runs.
    host.step("Compare the measurements with the expected firmware");
    let findings = appraise(&host.reference_values()?, &described, pcrs);
    host.appraisal(findings.clone());
    host.note("The expected values are SHA-384 hashes that the driver computes from the images that the page loaded. The other measurements cover settings and fuses, and the driver has no expected value for them.");
    host.note("The chain has no certificate of the IDevID, so this shows what the device runs and not which device it is.");
    let mut failed: Vec<&str> = findings
        .iter()
        .filter(|finding| finding.is_failure())
        .map(|finding| finding.component.as_str())
        .collect();
    failed.sort();
    failed.dedup();
    if !failed.is_empty() {
        return Err(format!(
            "the device does not run the expected firmware. No match for: {}",
            failed.join(", ")
        ));
    }

    host.step("CHUNK_GET with no response left");
    let response = requester
        .exchange(&[SPDM_12, CHUNK_GET, 0, 0, 0, 0], [SPDM_12, ERROR], 4)
        .await?;
    expect_eq("error code", response[2], UNEXPECTED_REQUEST)?;
    host.note("The responder answered UnexpectedRequest.");

    // KEY_EXCHANGE: [version][code][measurement summary hash type][slot]
    // [ReqSessionID x2][SessionPolicy][reserved][RandomData x32]
    // [ExchangeData x96][OpaqueDataLength x2]. The exchange data is the
    // requester's ECDH public key.
    host.step("KEY_EXCHANGE");
    let private_key = p384::SecretKey::from_slice(&ECDH_PRIVATE_KEY)
        .map_err(|e| format!("the ECDH private key: {e}"))?;
    // The uncompressed point: [0x04][x x48][y x48].
    let public_key = private_key.public_key().to_encoded_point(false);
    let public_key = public_key.as_bytes();
    expect_eq(
        "ECDH public key length",
        public_key.len(),
        1 + EXCHANGE_DATA_LEN,
    )?;
    let mut request = vec![SPDM_12, KEY_EXCHANGE, 0, 0];
    request.extend_from_slice(&REQ_SESSION_ID.to_le_bytes());
    request.extend_from_slice(&[0, 0]);
    request.extend_from_slice(&nonce);
    request.extend_from_slice(&public_key[1..]);
    request.extend_from_slice(&[0, 0]);
    // KEY_EXCHANGE_RSP: [version][code][HeartbeatPeriod][reserved]
    // [RspSessionID x2][MutAuthRequested][SlotIDParam][RandomData x32]
    // [ExchangeData x96][OpaqueDataLength x2][Signature x96]
    // [ResponderVerifyData x48]. It has no measurement summary hash,
    // because the request asked for none.
    let signature_start = 8 + NONCE_LEN + EXCHANGE_DATA_LEN + 2;
    let response_len = signature_start + SIGNATURE_LEN + HASH_LEN;
    let response = requester
        .exchange(&request, [SPDM_12, KEY_EXCHANGE_RSP], response_len)
        .await?;
    expect_eq("KEY_EXCHANGE_RSP length", response.len(), response_len)?;
    expect_eq("HeartbeatPeriod", response[2], 0)?;
    expect_eq("MutAuthRequested", response[6], 0)?;
    let responder_random = &response[8..8 + NONCE_LEN];
    if responder_random == [0; NONCE_LEN] || responder_random == nonce {
        return Err("the responder's RandomData is zero or the requester's".into());
    }
    let responder_key = &response[8 + NONCE_LEN..8 + NONCE_LEN + EXCHANGE_DATA_LEN];
    expect_eq(
        "OpaqueDataLength",
        u16_at(&response, signature_start - 2),
        0,
    )?;
    let (signature, verify_data) = response[signature_start..].split_at(SIGNATURE_LEN);
    let session_id = [request[4], request[5], response[4], response[5]];
    host.note(format!(
        "The requester sent ReqSessionID 0x{REQ_SESSION_ID:04x} and its ECDH P-384 public key. The responder answered with RspSessionID 0x{:04x}, its own public key, a signature and ResponderVerifyData.",
        u16_at(&response, 4)
    ));
    host.value("Session ID in secured messages", &session_id);

    // The transcript of the session: the three exchanges that negotiate the
    // connection, the digest of the certificate chain, `KEY_EXCHANGE` and
    // `KEY_EXCHANGE_RSP`. The responder signs a prefix, then the hash of the
    // transcript up to the signature.
    host.step("Check the KEY_EXCHANGE_RSP signature");
    let mut transcript = vca.clone();
    transcript.extend_from_slice(&digest);
    transcript.extend_from_slice(&request);
    transcript.extend_from_slice(&response[..signature_start]);
    if !x509::key_signed(
        leaf,
        &signed_message(KEY_EXCHANGE_RSP_CONTEXT, &transcript),
        signature,
    )? {
        return Err(format!(
            "the key of the {leaf_name} certificate did not sign KEY_EXCHANGE_RSP"
        ));
    }
    host.note(format!(
        "The key of the {leaf_name} certificate signed KEY_EXCHANGE_RSP. The signature covers GET_VERSION to ALGORITHMS, the digest of the certificate chain, KEY_EXCHANGE and KEY_EXCHANGE_RSP up to the signature, {} bytes.",
        transcript.len()
    ));
    transcript.extend_from_slice(signature);
    let th1 = Sha384::digest(&transcript);

    // The shared secret is the x coordinate of the product of the
    // responder's public key and the requester's private key. The handshake
    // secret is HKDF-Extract of it with a salt of zeros; HKDF-Extract is
    // the HMAC of the input with the salt as the key.
    host.step("Derive the handshake secrets");
    let responder_key = p384::PublicKey::from_sec1_bytes(&[&[0x04][..], responder_key].concat())
        .map_err(|e| format!("the responder's ExchangeData is not a P-384 point: {e}"))?;
    let shared_secret = (responder_key.to_projective() * *private_key.to_nonzero_scalar())
        .to_affine()
        .x();
    let handshake_secret = hmac(&[0; HASH_LEN], &shared_secret);
    let request_secret = derive(&handshake_secret, b"req hs data", &th1, HASH_LEN);
    let response_secret = derive(&handshake_secret, b"rsp hs data", &th1, HASH_LEN);
    let request_finished_key = derive(&request_secret, b"finished", &[], HASH_LEN);
    let response_finished_key = derive(&response_secret, b"finished", &[], HASH_LEN);
    host.note("The shared secret is the x coordinate of the ECDH result. The handshake secret is HKDF-Extract of it, and the request and response handshake secrets are HKDF-Expand of the handshake secret with TH1, the hash of the transcript up to the signature of KEY_EXCHANGE_RSP.");
    host.value("ECDH shared secret", &shared_secret);
    host.value("TH1", &th1);
    host.value("Handshake secret", &handshake_secret);
    host.value("Request handshake secret", &request_secret);
    host.value("Response handshake secret", &response_secret);
    if verify_data != hmac(&response_finished_key, &th1) {
        return Err(
            "ResponderVerifyData is not the HMAC of TH1 with the response finished key".into(),
        );
    }
    host.note("ResponderVerifyData is the HMAC of TH1 with the finished key of the response handshake secret, so the responder derived the same secrets.");
    transcript.extend_from_slice(verify_data);
    let mut handshake_keys =
        SessionKeys::new("handshake", session_id, request_secret, response_secret);

    // FINISH: [version][code][param1 = signature included][param2 = slot]
    // [RequesterVerifyData x48]. The verify data is the HMAC of the hash of
    // the transcript up to it. FINISH_RSP: [version][code][param1][param2].
    // Both are in secured messages with the handshake secrets.
    host.step("FINISH in a secured message");
    let mut request = vec![SPDM_12, FINISH, 0, 0];
    transcript.extend_from_slice(&request);
    let requester_verify_data = hmac(&request_finished_key, &Sha384::digest(&transcript));
    request.extend_from_slice(&requester_verify_data);
    transcript.extend_from_slice(&requester_verify_data);
    let response = requester
        .exchange_secured(&mut handshake_keys, &request, [SPDM_12, FINISH_RSP], 4)
        .await?;
    expect_eq(
        "FINISH_RSP",
        &response[..],
        &[SPDM_12, FINISH_RSP, 0, 0][..],
    )?;
    transcript.extend_from_slice(&response);
    let th2 = Sha384::digest(&transcript);
    host.note("A secured message is an MCTP message of type 6: the session ID (4 bytes), the length of the rest (2 bytes), the ciphertext and a 16-byte tag. The plaintext is the length of the SPDM message (2 bytes) and the message. The cipher is AES-256-GCM, with the session ID and the length as additional data.");
    host.note("The key and the IV of a message are HKDF-Expand of the secret of its direction. The sequence number, which starts at 0 for each direction and is not sent, is XORed into the IV.");
    host.note("FINISH carries RequesterVerifyData, the HMAC of the hash of the transcript with the finished key of the request handshake secret. The responder accepted it with FINISH_RSP.");
    host.note("The secured FINISH_RSP is not authentic when its last byte differs.");

    // The data secrets, for the messages after FINISH_RSP.
    host.step("Derive the data secrets");
    let salt = derive(&handshake_secret, b"derived", &[], HASH_LEN);
    let master_secret = hmac(&salt, &[0; HASH_LEN]);
    let request_secret = derive(&master_secret, b"req app data", &th2, HASH_LEN);
    let response_secret = derive(&master_secret, b"rsp app data", &th2, HASH_LEN);
    host.note("The master secret is HKDF-Extract of zeros with a salt derived from the handshake secret. The request and response data secrets are HKDF-Expand of the master secret with TH2, the hash of the transcript up to FINISH_RSP.");
    host.value("TH2", &th2);
    host.value("Master secret", &master_secret);
    host.value("Request data secret", &request_secret);
    host.value("Response data secret", &response_secret);
    let mut data_keys = SessionKeys::new("data", session_id, request_secret, response_secret);

    host.step("GET_MEASUREMENTS in the session");
    let response = requester
        .exchange_secured(&mut data_keys, &count_request, [SPDM_12, MEASUREMENTS], 8)
        .await?;
    expect_eq("number of measurements", response[2], 1)?;
    host.note("The responder answered a request in the session, with the data keys. The sequence numbers start at 0 again.");

    // END_SESSION: [version][code][param1 = attributes][param2].
    // END_SESSION_ACK: [version][code][param1][param2].
    host.step("END_SESSION");
    let response = requester
        .exchange_secured(
            &mut data_keys,
            &[SPDM_12, END_SESSION, 0, 0],
            [SPDM_12, END_SESSION_ACK],
            4,
        )
        .await?;
    expect_eq(
        "END_SESSION_ACK",
        &response[..],
        &[SPDM_12, END_SESSION_ACK, 0, 0][..],
    )?;
    host.note("The responder ended the session.");

    // Slot 1 has no chain.
    host.step("GET_CERTIFICATE for an empty slot");
    let response = requester
        .exchange(
            &[SPDM_12, GET_CERTIFICATE, 1, 0, 0, 0, 0xff, 0xff],
            [SPDM_12, ERROR],
            4,
        )
        .await?;
    expect_eq("error code", response[2], INVALID_REQUEST)?;
    host.note("The responder answered InvalidRequest.");

    host.step("CHALLENGE for an empty slot");
    let mut request = vec![SPDM_12, CHALLENGE, 1, 0];
    request.extend_from_slice(&nonce);
    let response = requester.exchange(&request, [SPDM_12, ERROR], 4).await?;
    expect_eq("error code", response[2], INVALID_REQUEST)?;
    host.note("The responder answered InvalidRequest.");

    host.step("GET_VERSION after the errors");
    let versions = requester.get_version().await?;
    if !versions.contains(&SPDM_12) {
        return Err("the responder does not list SPDM 1.2".into());
    }

    // A connection with a `DataTransferSize` for which the signature of
    // `MEASUREMENTS` starts in one chunk and ends in the next.
    host.step(&format!(
        "Negotiate DataTransferSize {SPLIT_SIGNATURE_TRANSFER_SIZE}"
    ));
    requester
        .get_capabilities(SPLIT_SIGNATURE_TRANSFER_SIZE)
        .await?;
    requester.negotiate_algorithms().await?;
    let mut transcript = requester.transcript.clone();

    host.step("MEASUREMENTS with the signature split between chunks");
    let (request, response, chunks) = requester.get_signed_measurements(&nonce).await?;
    let signature_start = response.len() - SIGNATURE_LEN;
    let last_chunk_start = response.len() - chunks.last().copied().unwrap_or(0);
    if chunks.is_empty() || last_chunk_start <= signature_start {
        return Err("the signature does not start before the last chunk".into());
    }
    host.note(format!(
        "MEASUREMENTS of {} bytes in chunks of {chunks:?} bytes: the signature starts {} bytes before the last chunk.",
        response.len(),
        last_chunk_start - signature_start
    ));
    transcript.extend_from_slice(&request);
    transcript.extend_from_slice(&response[..signature_start]);
    if !x509::key_signed(
        leaf,
        &signed_message(MEASUREMENTS_CONTEXT, &transcript),
        &response[signature_start..],
    )? {
        return Err(format!(
            "the key of the {leaf_name} certificate did not sign MEASUREMENTS"
        ));
    }
    host.note(format!(
        "The key of the {leaf_name} certificate signed MEASUREMENTS."
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        certificates, quote_hashed_nonce, signed_message, CHALLENGE_AUTH_CONTEXT,
        MEASUREMENTS_CONTEXT, SIGNING_PREFIX_LEN,
    };

    #[test]
    fn signing_prefix_ends_with_the_context() {
        for context in [CHALLENGE_AUTH_CONTEXT, MEASUREMENTS_CONTEXT] {
            let message = signed_message(context, b"transcript");
            assert_eq!(message.len(), SIGNING_PREFIX_LEN + 48);
            assert_eq!(&message[..16], b"dmtf-spdm-v1.2.*");
            assert_eq!(&message[48..64], b"dmtf-spdm-v1.2.*");
            assert!(message[64..SIGNING_PREFIX_LEN - context.len()]
                .iter()
                .all(|byte| *byte == 0));
            assert_eq!(
                &message[SIGNING_PREFIX_LEN - context.len()..SIGNING_PREFIX_LEN],
                context
            );
        }
    }

    #[test]
    fn reverses_each_word_of_the_quote_nonce() {
        assert_eq!(
            quote_hashed_nonce(&[1, 2, 3, 4, 5, 6, 7, 8]),
            [4, 3, 2, 1, 8, 7, 6, 5]
        );
    }

    #[test]
    fn splits_concatenated_certificates() {
        let mut der = vec![0x30, 0x82, 0x00, 0x02, 0xaa, 0xbb];
        der.extend_from_slice(&[0x30, 0x82, 0x01, 0x00]);
        der.extend_from_slice(&[0; 256]);
        let split = certificates(&der).unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!(split[0], [0x30, 0x82, 0x00, 0x02, 0xaa, 0xbb]);
        assert_eq!(split[1].len(), 260);
        assert!(certificates(&[]).unwrap().is_empty());
    }

    #[test]
    fn rejects_a_malformed_chain() {
        // Not a SEQUENCE with a two-byte length.
        assert!(certificates(&[0x30, 0x81, 0x01, 0x00]).is_err());
        // The length runs past the end.
        assert!(certificates(&[0x30, 0x82, 0x00, 0x05, 0x00]).is_err());
        // Too short for a header.
        assert!(certificates(&[0x30, 0x82]).is_err());
    }
}
