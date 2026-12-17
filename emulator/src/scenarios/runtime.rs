// Licensed under the Apache-2.0 license

//! Driver for OpenPRoT's runtime image
//! (`//product/caliptra_mcu/runtime:runtime`), the firmware that a product
//! runs.
//!
//! It follows `product/caliptra_mcu/runtime/host_test.rs` in OpenPRoT, and
//! makes the checks that need no change to the device: the image starts its
//! services, reads the handoff table of the ROM and records in the MCI that
//! it has started. It then answers an MCTP control request and an SPDM
//! request. After that the page can send requests to it
//! ([`crate::console`]).

use mcu_hw_model::McuHwModel;

use super::{spdm, Driver, ScenarioFuture, BOOT_TIMEOUT_CYCLES};
use crate::console::request;
use crate::decode;
use crate::host::Host;
use crate::mctp::MctpHost;

pub const DRIVER: Driver = Driver {
    name: "runtime",
    description: "Boots the runtime image, waits for its services, and sends it an MCTP control request and an SPDM request.",
    console: true,
    start,
};

/// The lines that the image logs as it starts, as in `host_test.rs`, and
/// what each one means.
const STARTUP_LOG: [(&str, &str); 4] = [
    (
        "ROM handoff table 1.",
        "The image read the handoff table of the MCU ROM.",
    ),
    ("kernel started", "The kernel started."),
    (
        "mctp control: responder ready",
        "The MCTP control responder waits for requests.",
    ),
    (spdm::READY, "The SPDM responder waits for requests."),
];

/// Cycles to wait for each of those lines.
const START_TIMEOUT_CYCLES: u64 = 100_000_000;

/// `FIRMWARE_OS_INITIALIZED` in the MCI's firmware flow status.
const OS_INITIALIZED: u32 = 1 << 24;

fn start(host: Host) -> ScenarioFuture {
    Box::pin(run(host))
}

async fn run(host: Host) -> Result<(), String> {
    host.step("Boot Caliptra and the MCU ROM");
    host.wait_for_boot(BOOT_TIMEOUT_CYCLES).await?;

    host.step("Start the services of the image");
    for (line, meaning) in STARTUP_LOG {
        host.wait_for_log(line, START_TIMEOUT_CYCLES).await?;
        host.note(meaning);
    }
    if host.with_model(|m| m.mci_flow_status()) & OS_INITIALIZED == 0 {
        return Err("the image did not record in the MCI that the kernel started".into());
    }

    let mut mctp = MctpHost::new(&host, spdm::HOST_EID, spdm::DEVICE_EID)?;

    host.step("Get Endpoint ID");
    // The request bit with the instance ID, then the command. The response
    // has the completion code for success, the endpoint ID, the endpoint
    // type (a simple endpoint whose endpoint ID is its static one) and the
    // byte for the medium.
    let response = request(&host, &mut mctp, decode::CONTROL, &[0x80, 0x02]).await?;
    if response != [0x00, 0x02, 0x00, spdm::DEVICE_EID, 0x02, 0x00] {
        return Err(format!("Get Endpoint ID response: {response:02x?}"));
    }
    host.note(format!("The image has endpoint ID {}.", spdm::DEVICE_EID));

    host.step("GET_VERSION");
    let response = request(
        &host,
        &mut mctp,
        decode::SPDM,
        &[spdm::SPDM_10, spdm::GET_VERSION, 0, 0],
    )
    .await?;
    let versions = spdm::versions(&response)?;
    if !versions.contains(&spdm::SPDM_12) {
        return Err("the responder does not support SPDM 1.2".into());
    }
    host.note(spdm::versions_note(&versions));
    Ok(())
}
