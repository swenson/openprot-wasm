// Licensed under the Apache-2.0 license

//! Runs the scenarios that `build.sh` put in `www/` on the host: the same
//! images, emulator and drivers as in the browser.
//!
//! `SCENARIOS` (ids separated by spaces) limits the run to some of them.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use openprot_wasm::host::EventKind;
use openprot_wasm::machine::{BootImages, Machine, State, Tamper};
use openprot_wasm::parse_vendor_pk_hash;

/// The most cycles a scenario may take.
const MAX_CYCLES: u64 = 1_000_000_000;

/// Cycles per call to `Machine::run`.
const BATCH_CYCLES: u32 = 200_000;

/// Cycles to keep the emulator running after the scenario has passed.
const SETTLE_CYCLES: u64 = 2_000_000;

fn www() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../www")
}

/// Runs a scenario until its driver finishes, and a little longer if it
/// passed. Returns why it failed, with the end of the UART output.
fn run_scenario(scenario: &serde_json::Value, tamper: Option<Tamper>) -> Result<(), String> {
    let id = scenario["id"].as_str().unwrap();
    let image = |name: &str| {
        let path = www().join(scenario["images"][name]["path"].as_str().unwrap());
        std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
    };
    let (caliptra_rom, caliptra_fw) = (image("caliptra_rom"), image("caliptra_fw"));
    let (mcu_rom, mcu_fw) = (image("mcu_rom"), image("mcu_fw"));
    let soc_manifest = image("soc_manifest");
    // The images of the scenario's firmware update, if it has one.
    let update = scenario["update"].as_object().map(|update| {
        let image = |name: &str| {
            let path = www().join(update[name]["path"].as_str().unwrap());
            std::fs::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
        };
        (image("soc_manifest"), image("mcu_fw"))
    });
    let images = BootImages {
        caliptra_rom: &caliptra_rom,
        caliptra_fw: &caliptra_fw,
        soc_manifest: &soc_manifest,
        mcu_rom: &mcu_rom,
        mcu_fw: &mcu_fw,
        vendor_pk_hash: parse_vendor_pk_hash(scenario["vendor_pk_hash"].as_str().unwrap()).unwrap(),
        update: update
            .as_ref()
            .map(|(soc_manifest, mcu_fw)| (soc_manifest.as_slice(), mcu_fw.as_slice())),
    };
    // On the host the model keeps flash contents in these files in the
    // working directory. A browser starts every run with erased flash.
    for flash in ["primary_flash", "secondary_flash"] {
        let _ = std::fs::remove_file(flash);
    }
    let mut machine = Machine::new(&images, scenario["driver"].as_str().unwrap(), tamper).unwrap();
    let started = Instant::now();

    let mut uart = String::new();
    let mut passed_at = None;
    loop {
        machine.run(BATCH_CYCLES);
        uart.push_str(&machine.take_uart());
        for event in machine.take_events() {
            match event.kind {
                EventKind::Step { name } => println!("[{id}] {:>11} step: {name}", event.cycle),
                EventKind::Note { text } => println!("[{id}] {:>11}   {text}", event.cycle),
                EventKind::Message {
                    direction,
                    protocol,
                    name,
                    bytes,
                } => println!(
                    "[{id}] {:>11}   {direction:?} {protocol} {name}: {bytes}",
                    event.cycle
                ),
                EventKind::Value { name, bytes } => {
                    println!("[{id}] {:>11}   {name}: {bytes}", event.cycle)
                }
                EventKind::Progress { name, done, total } => {
                    println!(
                        "[{id}] {:>11}   {name}: {done} of {total} bytes",
                        event.cycle
                    )
                }
                EventKind::Certificate { name, certificate } => println!(
                    "[{id}] {:>11}   {name} certificate: subject {:?}, issuer {:?}. {}",
                    event.cycle,
                    certificate.subject_common_name().unwrap_or("?"),
                    certificate.issuer_common_name().unwrap_or("?"),
                    certificate.signature_check.text
                ),
                EventKind::Appraisal { findings } => {
                    for finding in findings {
                        println!("[{id}] {:>11}   {finding:?}", event.cycle);
                    }
                }
            }
        }
        let tail = || &uart[uart.len().saturating_sub(4000)..];
        match machine.state() {
            State::Failed(e) => {
                return Err(format!(
                    "scenario {id} failed after {} cycles: {e}\nUART tail:\n{}",
                    machine.cycles(),
                    tail()
                ))
            }
            State::Passed if passed_at.is_none() => {
                let seconds = started.elapsed().as_secs_f64();
                println!(
                    "[{id}] passed after {} cycles in {seconds:.2} s ({:.2} MHz)",
                    machine.cycles(),
                    machine.cycles() as f64 / seconds / 1e6
                );
                passed_at = Some(machine.cycles());
            }
            _ => {}
        }
        // The emulator must keep running after the driver has finished.
        if passed_at.is_some_and(|at| machine.cycles() >= at + SETTLE_CYCLES) {
            assert_eq!(
                machine.fatal_error(),
                None,
                "fatal error after the scenario passed"
            );
            return Ok(());
        }
        assert!(
            machine.cycles() < MAX_CYCLES,
            "scenario {id} still running after {MAX_CYCLES} cycles\nUART tail:\n{}",
            tail()
        );
    }
}

/// Runs `test` with the built scenarios that `SCENARIOS` allows, in a
/// directory of its own for the flash files. One test runs at a time.
fn with_scenarios(test: impl FnOnce(&[serde_json::Value])) {
    static WORK: Mutex<()> = Mutex::new(());
    let _lock = WORK.lock().unwrap_or_else(|e| e.into_inner());

    let path = www().join("scenarios.json");
    let manifest = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {} (run ./build.sh first): {e}", path.display()));
    let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    let only = std::env::var("SCENARIOS").unwrap_or_default();
    let only: Vec<&str> = only.split_whitespace().collect();

    let work = std::env::temp_dir().join(format!("openprot-wasm-test-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    std::env::set_current_dir(&work).unwrap();

    let mut scenarios = manifest["scenarios"].as_array().unwrap().clone();
    scenarios.retain(|s| only.is_empty() || only.contains(&s["id"].as_str().unwrap()));
    test(&scenarios);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn built_scenarios_pass() {
    with_scenarios(|scenarios| {
        assert!(!scenarios.is_empty(), "no scenario to run");
        for scenario in scenarios {
            if let Err(e) = run_scenario(scenario, None) {
                panic!("{e}");
            }
        }
    });
}

/// A changed image is refused, for the reason that fits the image.
#[test]
fn tampering_is_noticed() {
    const CASES: [(&str, Tamper, &str); 6] = [
        (
            "spdm",
            Tamper::CaliptraFw,
            "IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH",
        ),
        (
            "spdm",
            Tamper::SocManifest,
            "RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID",
        ),
        (
            "spdm",
            Tamper::McuFw,
            "IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH",
        ),
        (
            "spdm",
            Tamper::Reference,
            "expected firmware. No match for: MCU firmware",
        ),
        (
            "pldm",
            Tamper::UpdateSocManifest,
            "Caliptra rejected the staged SoC manifest",
        ),
        (
            "pldm",
            Tamper::UpdateMcuFw,
            "does not match the SoC manifest",
        ),
    ];
    with_scenarios(|scenarios| {
        for (id, tamper, reason) in CASES {
            let Some(scenario) = scenarios.iter().find(|s| s["id"] == id) else {
                continue;
            };
            let error = run_scenario(scenario, Some(tamper)).expect_err("the scenario passed");
            println!("{tamper:?}: {}", error.lines().next().unwrap());
            assert!(error.contains(reason), "{tamper:?}: {error}");
        }
    });
}
