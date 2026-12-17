// Licensed under the Apache-2.0 license

//! The emulated Caliptra subsystem and the scenario driver that runs against
//! it.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use caliptra_hw_model_types::{EtrngResponse, RandomEtrngResponses, RandomNibbles};
use mcu_hw_model::{Fuses, InitParams, McuHwModel, ModelEmulated};
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::appraisal::ReferenceValues;
use crate::console::{self, Request};
use crate::host::{exit_status, Event, Host, Shared, UpdateImages};
use crate::scenarios::{self, ScenarioFuture};

/// The driver is polled after every this many cycles.
const SLICE_CYCLES: u32 = 500;

/// Seed of the emulated TRNG. Fixed, so that a run is repeatable.
const TRNG_SEED: u64 = 42;

/// The longest payload of a request from the page. It is more than any
/// message that the services of the runtime image read.
const MAX_REQUEST_LEN: usize = 4096;

/// The images a scenario boots: what OpenPRoT's `caliptra_mcu_image` rule
/// lists in its `.boot_env` file.
pub struct BootImages<'a> {
    pub caliptra_rom: &'a [u8],
    pub caliptra_fw: &'a [u8],
    pub soc_manifest: &'a [u8],
    pub mcu_rom: &'a [u8],
    pub mcu_fw: &'a [u8],
    /// SHA-384 of the vendor public keys that signed the Caliptra firmware.
    pub vendor_pk_hash: [u8; 48],
    /// The SoC manifest and the MCU firmware of the scenario's firmware
    /// update, if it has one: the boot files of a second image, which the
    /// driver sends to the first.
    pub update: Option<(&'a [u8], &'a [u8])>,
}

/// What to change before a run, to see who notices. One bit in the middle of
/// the image is flipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    CaliptraFw,
    SocManifest,
    McuFw,
    /// The SoC manifest of the firmware update.
    UpdateSocManifest,
    /// The MCU firmware of the firmware update.
    UpdateMcuFw,
    /// The copy of the MCU firmware that the verifier computes its reference
    /// value from. The device boots the unchanged firmware, so to the
    /// verifier it runs a signed image other than the expected one.
    Reference,
}

impl Tamper {
    /// The choice with this name, as the page has it in its URL.
    pub fn parse(name: &str) -> Result<Self, String> {
        Ok(match name {
            "caliptra-fw" => Self::CaliptraFw,
            "soc-manifest" => Self::SocManifest,
            "mcu-fw" => Self::McuFw,
            "update-soc-manifest" => Self::UpdateSocManifest,
            "update-mcu-fw" => Self::UpdateMcuFw,
            "reference" => Self::Reference,
            _ => return Err(format!("nothing to tamper with is named {name:?}")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The driver has not finished.
    Running,
    Passed,
    Failed(String),
}

/// Whether the device takes requests from the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Console {
    /// The scenario has not passed, or its device takes no requests after it.
    Unavailable,
    Ready,
    /// The device has not answered the last request.
    Busy,
}

pub struct Machine {
    shared: Rc<Shared>,
    /// The driver, until it finishes.
    scenario: Option<ScenarioFuture>,
    state: State,
    /// Whether the device takes requests once the scenario has passed.
    has_console: bool,
    /// Sends the page's requests, once the scenario has passed.
    console: Option<ScenarioFuture>,
    /// UART output that `take_uart` has not returned yet.
    uart: String,
    /// How many of the driver's events `take_events` has returned.
    events_taken: usize,
}

/// `image`, with the lowest bit of its middle byte flipped if `flip` is set.
fn flip_bit_if(flip: bool, image: &[u8]) -> Cow<'_, [u8]> {
    let mut image = Cow::Borrowed(image);
    if flip && !image.is_empty() {
        let middle = image.len() / 2;
        image.to_mut()[middle] ^= 1;
    }
    image
}

impl Machine {
    /// Creates the machine, releases it from reset and starts `driver`.
    ///
    /// The model is set up as OpenPRoT's host tests set it up
    /// (`product/caliptra_mcu/tooling/test_boot_files.rs`), except that booting does
    /// not block: the driver waits for the boot instead.
    ///
    /// `tamper` changes an image first. The driver's reference values are
    /// those of the unchanged images, except with [`Tamper::Reference`].
    /// Fails if `tamper` names an image of a firmware update and the scenario
    /// has none.
    pub fn new(images: &BootImages, driver: &str, tamper: Option<Tamper>) -> Result<Self, String> {
        let driver =
            scenarios::find(driver).ok_or_else(|| format!("no driver named {driver:?}"))?;

        if matches!(
            tamper,
            Some(Tamper::UpdateSocManifest | Tamper::UpdateMcuFw)
        ) && images.update.is_none()
        {
            return Err("the scenario has no firmware update to tamper with".into());
        }
        // `image`, with a bit flipped if `tamper` is `target`.
        let tampered = |image, target| flip_bit_if(tamper == Some(target), image);
        let references = ReferenceValues::from_images(
            images.caliptra_fw,
            images.soc_manifest,
            &tampered(images.mcu_fw, Tamper::Reference),
        );

        // Fuses take the vendor PK hash as big-endian words.
        let mut fuse_hash = [0u32; 12];
        for (word, chunk) in fuse_hash
            .iter_mut()
            .zip(images.vendor_pk_hash.chunks_exact(4))
        {
            *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let itrng_nibbles: Box<dyn Iterator<Item = u8> + Send> =
            Box::new(RandomNibbles(StdRng::seed_from_u64(TRNG_SEED)));
        let etrng_responses: Box<dyn Iterator<Item = EtrngResponse> + Send> =
            Box::new(RandomEtrngResponses(StdRng::seed_from_u64(TRNG_SEED)));

        let params = InitParams {
            fuses: Fuses {
                vendor_pk_hash: fuse_hash,
                ..Default::default()
            },
            caliptra_rom: images.caliptra_rom,
            caliptra_firmware: &tampered(images.caliptra_fw, Tamper::CaliptraFw),
            soc_manifest: &tampered(images.soc_manifest, Tamper::SocManifest),
            mcu_rom: images.mcu_rom,
            mcu_firmware: &tampered(images.mcu_fw, Tamper::McuFw),
            vendor_pk_hash: Some(images.vendor_pk_hash),
            active_mode: true,
            enable_mcu_uart_log: true,
            check_booted_to_runtime: false,
            // The UART text is read from the model's output instead.
            log_writer: Box::new(std::io::sink()),
            itrng_nibbles,
            etrng_responses,
            random_sram_puf: false,
            // A write to the emulator's exit register is recorded, and halts
            // the MCU, instead of exiting the process.
            capture_mcu_exit: true,
            // Caliptra's UART would otherwise go to stdout.
            caliptra_uart_to_output: true,
            ..Default::default()
        };
        let mut model = ModelEmulated::new_unbooted(params)
            .map_err(|e| format!("creating the emulator: {e}"))?;
        model
            .boot()
            .map_err(|e| format!("starting the emulator: {e}"))?;

        let shared = Rc::new(Shared {
            model: RefCell::new(model),
            update: images.update.map(|(soc_manifest, mcu_fw)| UpdateImages {
                soc_manifest: tampered(soc_manifest, Tamper::UpdateSocManifest).into(),
                mcu_fw: tampered(mcu_fw, Tamper::UpdateMcuFw).into(),
            }),
            references,
            log: RefCell::new(Vec::new()),
            events: RefCell::new(Vec::new()),
            request: RefCell::new(None),
            slice: Cell::new(0),
        });
        let scenario = (driver.start)(Host {
            shared: shared.clone(),
        });
        let mut machine = Self {
            shared,
            scenario: Some(scenario),
            state: State::Running,
            has_console: driver.console,
            console: None,
            uart: String::new(),
            events_taken: 0,
        };
        // Lets the driver report its first step before the first cycle.
        machine.poll_scenario();
        Ok(machine)
    }

    /// Runs the emulator for `cycles` cycles, polling the driver as it goes.
    /// The emulator keeps running after the driver has finished.
    pub fn run(&mut self, cycles: u32) {
        let mut left = cycles;
        while left > 0 {
            let slice = left.min(SLICE_CYCLES);
            left -= slice;
            {
                let mut model = self.shared.model.borrow_mut();
                for _ in 0..slice {
                    model.step();
                }
                let out = model.output().take(usize::MAX);
                if !out.is_empty() {
                    self.shared
                        .log
                        .borrow_mut()
                        .extend_from_slice(out.as_bytes());
                    self.uart.push_str(&out);
                }
            }
            self.shared.slice.set(self.shared.slice.get() + 1);
            self.poll_scenario();
        }
    }

    fn poll_scenario(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        if let Some(console) = self.console.as_mut() {
            // It ends only if it cannot start.
            if console.as_mut().poll(&mut cx).is_ready() {
                self.console = None;
            }
        }
        let Some(scenario) = self.scenario.as_mut() else {
            return;
        };
        if let Poll::Ready(result) = scenario.as_mut().poll(&mut cx) {
            self.scenario = None;
            self.state = match result {
                Ok(()) => {
                    if self.has_console {
                        self.console = Some(Box::pin(console::serve(Host {
                            shared: self.shared.clone(),
                        })));
                    }
                    State::Passed
                }
                Err(e) => State::Failed(e),
            };
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Whether `send_request` takes a request.
    pub fn console(&self) -> Console {
        if self.console.is_none() {
            Console::Unavailable
        } else if self.shared.request.borrow().is_some() {
            Console::Busy
        } else {
            Console::Ready
        }
    }

    /// Sends a request to the device, as an MCTP message of type `msg_type`
    /// with `payload` after the type byte. The exchange happens in the next
    /// calls of `run`: it is reported as events, and `console` returns
    /// [`Console::Busy`] until it has ended. A request that the device does
    /// not answer ends after a timeout.
    ///
    /// Fails, and sends nothing, if `console` is not [`Console::Ready`], if
    /// `msg_type` is not below 128 or if `payload` is longer than 4096 bytes.
    pub fn send_request(&mut self, msg_type: u8, payload: Vec<u8>) -> Result<(), String> {
        match self.console() {
            Console::Ready => {}
            Console::Busy => return Err("the device has not answered the last request".into()),
            Console::Unavailable => return Err("the device takes no requests now".into()),
        }
        if msg_type >= 0x80 {
            return Err(format!("MCTP message type {msg_type} is not below 128"));
        }
        if payload.len() > MAX_REQUEST_LEN {
            return Err(format!(
                "the request has {} bytes, and the most is {MAX_REQUEST_LEN}",
                payload.len()
            ));
        }
        *self.shared.request.borrow_mut() = Some(Request { msg_type, payload });
        Ok(())
    }

    /// The emulator's cycle count.
    pub fn cycles(&self) -> u64 {
        self.shared.model.borrow_mut().cycle_count()
    }

    /// The status the MCU firmware exited with, if it has exited: 0 for a
    /// pass.
    pub fn mcu_exit_status(&self) -> Option<i32> {
        exit_status(&mut self.shared.model.borrow_mut())
    }

    /// The fatal error the MCU firmware has reported in MCI, if any.
    pub fn fatal_error(&self) -> Option<u32> {
        self.shared.model.borrow_mut().mci_fw_fatal_error()
    }

    /// The UART output of Caliptra and the MCU since the last call.
    pub fn take_uart(&mut self) -> String {
        std::mem::take(&mut self.uart)
    }

    /// The events the driver has reported since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        let events = self.shared.events.borrow();
        let new = events[self.events_taken..].to_vec();
        self.events_taken = events.len();
        new
    }
}
