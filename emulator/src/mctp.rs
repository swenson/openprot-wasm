// Licensed under the Apache-2.0 license

//! MCTP over I3C (DSP0233) from the host's side: the bus owner that sends
//! requests to the device's endpoint and reads its responses.

use crate::host::Host;
use crate::i3c::I3cHost;

/// The MCTP transport header: version, destination EID, source EID, flags.
const HEADER_LEN: usize = 4;

/// The most message bytes the host puts in one packet unless a driver asks
/// for more: the MCTP baseline transmission unit. OpenPRoT's host tests that
/// also run on the FPGA send the same.
const BASELINE_PACKET_BODY: usize = 64;

/// The most message bytes that fit in one packet: with the transport header
/// and the PEC, the packet fills the 256-byte receive FIFO of the device's
/// I3C target but for one byte.
const MAX_PACKET_BODY: usize = 250;

/// The largest packet the device sends, header included.
const MAX_REPLY_PACKET: usize = 254;

/// Cycles to let the device drain one packet from its receive FIFO before
/// the next is written, unless a driver asks for another gap. OpenPRoT's
/// host tests wait at least as long.
const WRITE_GAP_CYCLES: u64 = 150_000;

/// Cycles to wait for each packet of a response, unless a driver asks for
/// another timeout.
const REPLY_TIMEOUT_CYCLES: u64 = 50_000_000;

const FLAG_SOM: u8 = 0x80;
const FLAG_EOM: u8 = 0x40;
const FLAG_TAG_OWNER: u8 = 0x08;
const TAG_MASK: u8 = 0x07;

/// The host's MCTP endpoint.
pub struct MctpHost {
    host: Host,
    i3c: I3cHost,
    /// The host's EID.
    own_eid: u8,
    /// The device's EID.
    device_eid: u8,
    /// The tag of the next request.
    tag: u8,
    /// The most message bytes the host puts in one packet.
    packet_body: usize,
    /// Cycles the host leaves the device after each packet it writes.
    write_gap: u64,
    /// Cycles the host waits for each packet of a response.
    reply_timeout: u64,
    /// Whether the host takes a new EID of the device from its packets.
    follow_device_eid: bool,
    /// The tags of the requests that the device has not answered, as a bit
    /// mask.
    unanswered: u8,
}

/// A request that the device sent.
pub struct DeviceRequest {
    /// The tag, which the response repeats.
    pub tag: u8,
    /// The message type.
    pub msg_type: u8,
    pub payload: Vec<u8>,
}

impl MctpHost {
    pub fn new(host: &Host, own_eid: u8, device_eid: u8) -> Result<Self, String> {
        Ok(Self {
            host: host.clone(),
            i3c: I3cHost::new(host)?,
            own_eid,
            device_eid,
            tag: 0,
            packet_body: BASELINE_PACKET_BODY,
            write_gap: WRITE_GAP_CYCLES,
            reply_timeout: REPLY_TIMEOUT_CYCLES,
            follow_device_eid: false,
            unanswered: 0,
        })
    }

    /// Sets the most message bytes the host puts in one packet. The default
    /// is the MCTP baseline, 64.
    pub fn set_packet_body(&mut self, bytes: usize) {
        self.packet_body = bytes.clamp(1, MAX_PACKET_BODY);
    }

    /// Sets the cycles the host leaves the device to drain a packet from its
    /// receive FIFO before it writes the next. The default is 150,000.
    pub fn set_write_gap(&mut self, cycles: u64) {
        self.write_gap = cycles;
    }

    /// Sets the cycles the host waits for each packet of a response. The
    /// default is 50,000,000.
    pub fn set_reply_timeout(&mut self, cycles: u64) {
        self.reply_timeout = cycles;
    }

    /// Makes the host take the device's EID from the packets that it reads.
    /// A device that is given another EID answers from it. By default a
    /// packet from another EID is an error.
    pub fn follow_device_eid(&mut self) {
        self.follow_device_eid = true;
    }

    /// The EID that the host sends to.
    pub fn device_eid(&self) -> u8 {
        self.device_eid
    }

    /// Sends `payload` to the device as a request of message type `msg_type`
    /// and returns the payload of the response. Drops the responses to
    /// earlier requests that had timed out.
    pub async fn request(&mut self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        let tag = self.tag;
        self.tag = (self.tag + 1) & TAG_MASK;
        let mut body = vec![msg_type];
        body.extend_from_slice(payload);
        // The tags wrap, so a request that timed out may have had this one.
        self.unanswered &= !(1 << tag);
        self.write_message(&body, tag, true).await?;

        let reply = loop {
            let (reply_tag, tag_owner, reply) = match self.read_message().await {
                Ok(message) => message,
                Err(e) => {
                    self.unanswered |= 1 << tag;
                    return Err(e);
                }
            };
            if tag_owner {
                return Err("expected a response, but the device sent a request".into());
            }
            if reply_tag == tag {
                break reply;
            }
            if self.unanswered & (1 << reply_tag) == 0 {
                return Err(format!(
                    "the response has tag {reply_tag}, the request had {tag}"
                ));
            }
            self.unanswered &= !(1 << reply_tag);
        };
        match reply.split_first() {
            Some((&reply_type, payload)) if reply_type & 0x7f == msg_type => Ok(payload.to_vec()),
            Some((&reply_type, _)) => Err(format!(
                "the response has message type {}, the request had {msg_type}",
                reply_type & 0x7f
            )),
            None => Err("the response is empty".into()),
        }
    }

    /// Waits for a request from the device.
    pub async fn receive_request(&mut self) -> Result<DeviceRequest, String> {
        let (tag, tag_owner, body) = self.read_message().await?;
        if !tag_owner {
            return Err("expected a request, but the device sent a response".into());
        }
        match body.split_first() {
            Some((&msg_type, payload)) => Ok(DeviceRequest {
                tag,
                msg_type: msg_type & 0x7f,
                payload: payload.to_vec(),
            }),
            None => Err("the request is empty".into()),
        }
    }

    /// Answers `request` with `payload`.
    pub async fn respond(&mut self, request: &DeviceRequest, payload: &[u8]) -> Result<(), String> {
        let mut body = vec![request.msg_type];
        body.extend_from_slice(payload);
        self.write_message(&body, request.tag, false).await
    }

    /// Writes the packets of a message to the device, leaving it time to
    /// drain each from its receive FIFO.
    async fn write_message(&mut self, body: &[u8], tag: u8, tag_owner: bool) -> Result<(), String> {
        let packets = packets(
            body,
            self.packet_body,
            tag,
            tag_owner,
            self.device_eid,
            self.own_eid,
        );
        for packet in packets {
            self.i3c.private_write(&packet);
            self.host.run_for(self.write_gap).await?;
        }
        Ok(())
    }

    /// Reads one message from the device and reassembles it. Returns the tag,
    /// the tag owner bit and the body (the type byte, then the payload).
    async fn read_message(&mut self) -> Result<(u8, bool, Vec<u8>), String> {
        let mut body = Vec::new();
        loop {
            let packet = self.i3c.private_read(self.reply_timeout).await?;
            if packet.len() <= HEADER_LEN || packet.len() > MAX_REPLY_PACKET {
                return Err(format!("MCTP packet of {} bytes", packet.len()));
            }
            let (header, chunk) = packet.split_at(HEADER_LEN);
            let flags = header[3];
            if header[0] & 0x0f != 0x01 {
                return Err(format!("MCTP header version {}", header[0] & 0x0f));
            }
            if self.follow_device_eid && header[1] == self.own_eid {
                self.device_eid = header[2];
            }
            if header[1] != self.own_eid || header[2] != self.device_eid {
                return Err(format!(
                    "MCTP packet from EID {} to EID {}, expected from {} to {}",
                    header[2], header[1], self.device_eid, self.own_eid
                ));
            }
            if (flags & FLAG_SOM != 0) != body.is_empty() {
                return Err("MCTP packet out of order".into());
            }
            body.extend_from_slice(chunk);
            if flags & FLAG_EOM != 0 {
                return Ok((flags & TAG_MASK, flags & FLAG_TAG_OWNER != 0, body));
            }
        }
    }
}

/// The packets of a message: `body` (the type byte, then the payload) cut
/// into packets of at most `packet_body` bytes, each behind a transport
/// header. The flags mark the first and last packet and carry a 2-bit packet
/// sequence number, the tag owner bit (set for a request) and the tag.
fn packets(
    body: &[u8],
    packet_body: usize,
    tag: u8,
    tag_owner: bool,
    dest: u8,
    src: u8,
) -> Vec<Vec<u8>> {
    let chunks: Vec<&[u8]> = body.chunks(packet_body).collect();
    let last = chunks.len() - 1;
    chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut flags = (tag & TAG_MASK) | (((i & 0x03) as u8) << 4);
            if tag_owner {
                flags |= FLAG_TAG_OWNER;
            }
            if i == 0 {
                flags |= FLAG_SOM;
            }
            if i == last {
                flags |= FLAG_EOM;
            }
            let mut packet = vec![0x01, dest, src, flags];
            packet.extend_from_slice(chunk);
            packet
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::packets;

    #[test]
    fn one_packet_has_both_flags() {
        let p = packets(&[5, 0x10, 0x84, 0, 0], 64, 3, true, 8, 9);
        assert_eq!(
            p,
            vec![vec![0x01, 8, 9, 0xc0 | 0x08 | 3, 5, 0x10, 0x84, 0, 0]]
        );
    }

    #[test]
    fn long_message_is_cut_at_the_baseline() {
        let body: Vec<u8> = (0..130).collect();
        let p = packets(&body, 64, 0, false, 9, 8);
        assert_eq!(p.len(), 3);
        assert_eq!(p[0][3], 0x80);
        assert_eq!(p[1][3], 0x10);
        assert_eq!(p[2][3], 0x40 | 0x20);
        assert_eq!(p[0].len(), 68);
        assert_eq!(p[2].len(), 4 + 2);
    }
}
