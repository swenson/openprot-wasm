// Licensed under the Apache-2.0 license

//! Requests that the page sends to the device after a scenario has passed.
//!
//! [`serve`] runs after the driver of a scenario whose device still answers
//! MCTP requests. It sends what [`Machine::send_request`] takes, one request
//! at a time, and reports each request as a step.
//!
//! [`Machine::send_request`]: crate::machine::Machine::send_request

use crate::decode::{self, completion_code_name, describe, spdm_error_name};
use crate::host::{Direction, Host};
use crate::mctp::MctpHost;
use crate::scenarios::spdm;

/// Cycles to wait for the response to a request of the page. A device does
/// not answer a request that it cannot read, or of a type that it does not
/// support.
const REPLY_TIMEOUT_CYCLES: u64 = 10_000_000;

/// A request from the page.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    /// The MCTP message type, below 128.
    pub(crate) msg_type: u8,
    /// The message after the type byte.
    pub(crate) payload: Vec<u8>,
}

/// Sends the page's requests to the device, for as long as it is polled.
/// Returns only if the model has no I3C target.
pub(crate) async fn serve(host: Host) -> Result<(), String> {
    let mut mctp = MctpHost::new(&host, spdm::HOST_EID, spdm::DEVICE_EID)?;
    mctp.set_reply_timeout(REPLY_TIMEOUT_CYCLES);
    mctp.follow_device_eid();
    loop {
        let Request { msg_type, payload } = host.next_request().await;
        let (protocol, name) = describe(msg_type, &payload);
        host.step(&format!("Your request: {protocol} {name}"));
        let eid = mctp.device_eid();
        match request(&host, &mut mctp, msg_type, &payload).await {
            Ok(response) => {
                if let Some(text) = refusal(msg_type, &response) {
                    host.note(text);
                }
            }
            Err(e) => host.note(format!("No response: {e}.")),
        }
        if mctp.device_eid() != eid {
            host.note(format!(
                "The device answered from endpoint ID {}, and the host now sends to that ID.",
                mctp.device_eid()
            ));
        }
        host.finish_request();
    }
}

/// Sends `payload` to the device as a request of type `msg_type`, and
/// reports the request and the response to the page. Returns the payload of
/// the response.
pub(crate) async fn request(
    host: &Host,
    mctp: &mut MctpHost,
    msg_type: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let (protocol, name) = describe(msg_type, payload);
    host.message(Direction::Tx, &protocol, &name, payload);
    let response = mctp.request(msg_type, payload).await?;
    let (protocol, name) = describe(msg_type, &response);
    host.message(Direction::Rx, &protocol, &name, &response);
    Ok(response)
}

/// A sentence on what `response` says in place of an answer, if it has none:
/// why the device refused the request, or how to read the answer.
fn refusal(msg_type: u8, response: &[u8]) -> Option<String> {
    // [version][ERROR][LargeResponse][0][handle] (DSP0274)
    if let (decode::SPDM, &[_, spdm::ERROR, spdm::LARGE_RESPONSE, _, handle]) = (msg_type, response)
    {
        return Some(format!(
            "The response does not fit in one message. CHUNK_GET with handle 0x{handle:02x} reads it."
        ));
    }
    let (code, name) = match (msg_type, response) {
        // [instance ID][command][completion code]
        (decode::CONTROL, &[_, _, code, ..]) if code != 0 => (code, completion_code_name(code)),
        // [version][ERROR][error code][error data]
        (decode::SPDM, &[_, spdm::ERROR, code, ..]) => (code, spdm_error_name(code)),
        _ => return None,
    };
    Some(format!(
        "The device refused the request with code 0x{code:02x}, {name}."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_a_refusal() {
        let text = refusal(decode::CONTROL, &[0x00, 0x03, 0x05]).unwrap();
        assert!(text.contains("ERROR_UNSUPPORTED_CMD"), "{text}");
        let text = refusal(decode::SPDM, &[0x12, 0x7f, 0x04, 0]).unwrap();
        assert!(text.contains("UnexpectedRequest"), "{text}");
        assert_eq!(refusal(decode::CONTROL, &[0x00, 0x02, 0x00, 8, 2, 0]), None);
        assert_eq!(refusal(decode::SPDM, &[0x10, 0x04, 0, 0]), None);
    }
}
