# openprot-wasm

Run [OpenPRoT](https://github.com/OpenPRoT/openprot)'s VeeR firmware (Caliptra
Subsystem 2.1) in a browser. The firmware runs on the Caliptra subsystem
emulator, compiled to WebAssembly as in
[caliptra-wasm](https://github.com/swenson/caliptra-wasm).

The page runs OpenPRoT's runtime image for the Caliptra MCU and some of its
VeeR test images. A scenario is one of these images plus a host driver: the
part of the image's test that OpenPRoT runs on the host, here compiled into
the page.

| Id | Scenario | Image | Host driver |
| --- | --- | --- | --- |
| `spdm` | SPDM responder | `//product/caliptra_mcu/tests/spdm:spdm_image` | `spdm` |
| `runtime` | Runtime image | `//product/caliptra_mcu/runtime:runtime` | `runtime` |
| `pldm` | PLDM firmware update | `//product/caliptra_mcu/tests/pldm:pldm_image` | `pldm` |
| `flash` | Flash driver | `//product/caliptra_mcu/tests/flash:flash` | `on-device` |
| `flash-service` | Flash service | `//product/caliptra_mcu/tests/flash_service:flash_service` | `on-device` |
| `sha` | SHA driver | `//product/caliptra_mcu/tests/sha:sha` | `on-device` |
| `rng` | RNG driver | `//product/caliptra_mcu/tests/rng:rng` | `on-device` |
| `ecdsa` | ECDSA driver | `//product/caliptra_mcu/tests/ecdsa:ecdsa` | `on-device` |
| `dpe` | DPE driver | `//product/caliptra_mcu/tests/dpe:dpe` | `on-device` |
| `mci` | MCI driver | `//product/caliptra_mcu/tests/mci:mci` | `on-device` |
| `handoff` | ROM handoff table | `//product/caliptra_mcu/tests/handoff:handoff` | `on-device` |

The four drivers:

- `spdm` is an SPDM requester. It follows OpenPRoT's
  `product/caliptra_mcu/tests/spdm/host_test.rs`: it sends `GET_VERSION`,
  `GET_CAPABILITIES` and `NEGOTIATE_ALGORITHMS` as MCTP messages over I3C and
  checks the responses. It then reads the certificate chain of slot 0 with
  `GET_DIGESTS` and `GET_CERTIFICATE`. The chain is Caliptra's LDevID, FMC
  alias and runtime alias certificates and a leaf certificate that Caliptra's
  DPE issues. The driver checks that the chain holds four certificates, that
  the root hash in the chain's header is the hash of the first certificate,
  and that the digest from `GET_DIGESTS` is the hash of the chain. It also
  checks that each certificate after the first is issued and signed by the
  one before it. The IDevID issues the LDevID certificate, and the chain has
  no IDevID certificate, so it has no key to check the LDevID certificate's
  signature with. The page shows that signature as not checked.

  The driver then sends `CHALLENGE`. The responder answers with
  `CHALLENGE_AUTH`, which it signs with the key of the leaf certificate
  through the `Sign` command of Caliptra's DPE. The signature covers every
  request and response from `GET_VERSION` to `CHALLENGE_AUTH`, without the
  signature itself. The driver records them and checks the signature with
  the key in the leaf certificate. The driver's nonce is fixed, as in the
  host test; a requester in use sends a random one.

  The driver then reads the measurements with `GET_MEASUREMENTS`. The
  responder has one measurement, a quote of Caliptra's PCRs. The signed
  `MEASUREMENTS` response (1985 bytes) is larger than the 1024 bytes that
  the responder sends in one message, so the responder answers
  `LargeResponse` and the driver reads the response in chunks with
  `CHUNK_GET`. The driver checks that the key of the leaf certificate signed
  the response, that the digest in the quote is the SHA-512 hash of the PCRs
  and the quote's nonce, cut to 48 bytes, and that the key of the FMC alias
  certificate signed that digest. Caliptra hashes the bytes of the nonce in
  a different order in the emulator and on the FPGA; the driver uses the
  emulator's.

  The driver then checks that the device runs the expected firmware, which
  OpenPRoT's host test does not do. It computes the measurements to expect
  from the images that the page loaded, and compares them with what the
  certificates and the quote say:

  | Measurement | Where | Expected value |
  | --- | --- | --- |
  | Caliptra FMC | FMC alias certificate | SHA-384 of the FMC in the firmware bundle |
  | Caliptra runtime | runtime alias certificate | SHA-384 of the runtime in the firmware bundle |
  | Caliptra runtime | leaf certificate (`RTMR`) and PCR 2 of the quote | a PCR extended once with the hash of the runtime |
  | SoC manifest | leaf certificate (`SOMV`, `SOMO`) | SHA-384 of the parts of its preamble that the vendor and the owner sign |
  | MCU firmware | leaf certificate (`MCFW`) | SHA-384 of the image |

  The other measurements cover fuses and settings (`CCIV` and the owner and
  vendor info in the FMC alias certificate). The page lists them without an
  expected value.

  The driver then starts a session. It sends `KEY_EXCHANGE` with an ECDH
  P-384 public key and checks that the key of the leaf certificate signed
  `KEY_EXCHANGE_RSP`. It derives the handshake secrets from the ECDH shared
  secret and the transcript, as the key schedule of SPDM 1.2 does, and
  checks the `ResponderVerifyData` of the response. It sends `FINISH` in a
  secured message, derives the data secrets, and sends `GET_MEASUREMENTS`
  and `END_SESSION` in secured messages. A secured message is an MCTP
  message of type 6: the session ID, a length, the AES-256-GCM ciphertext
  and the tag. The page shows each secret that the driver derives, and each
  SPDM message of the session both before encryption and as the secured
  message. The driver's ECDH key is fixed, as in the host test; a requester
  in use makes a new one for each session.

  The driver then checks that the responder refuses `GET_CERTIFICATE` and
  `CHALLENGE` for an empty slot and still answers `GET_VERSION` afterwards.
  Last, it negotiates a new connection with a `DataTransferSize` of 1000
  bytes, for which the signature of `MEASUREMENTS` starts in one chunk and
  ends in the next, and checks the signature again.
- `runtime` boots the runtime image, whose services are MCTP over I3C, an
  MCTP control responder, the SPDM responder of the `spdm` scenario, a system
  info server and a supervisor. It follows
  `product/caliptra_mcu/runtime/host_test.rs` and makes the checks of that
  test that need no change to the device. It waits for the image to read the
  ROM's handoff table, start the kernel and start the two responders. It then
  sends Get Endpoint ID and `GET_VERSION` and checks the responses. The tests
  of the watchdog, of a fatal hardware error and of an MCU reset are not
  ported.
- `pldm` is a PLDM update agent. It follows OpenPRoT's
  `product/caliptra_mcu/tests/pldm/host_test.rs`. The update is the SoC manifest and
  the MCU firmware of a second image, `//product/caliptra_mcu/tests/pldm/updated`.
  The driver reads the device's identifiers and firmware parameters, starts
  the update (`RequestUpdate`, `PassComponentTable`), and for each of the
  two components sends `UpdateComponent` and answers the device's
  `RequestFirmwareData` requests until the device reports
  `TransferComplete`, `VerifyComplete` and `ApplyComplete`. It then sends
  `ActivateFirmware` and waits for the second image to run.

  The device stages the components in memory that Caliptra can read. Caliptra
  checks the signatures of the manifest, and the device checks the firmware
  against the digest in the manifest. To activate the update, the device
  gives Caliptra the manifest and asks it to activate the firmware. Caliptra
  resets the MCU, copies the firmware to MCU SRAM, authorizes it against the
  manifest and releases the MCU. The second image passes if it finds that
  the MCU was reset for a hitless update.

  The page shows a transfer as a progress bar and lists the first
  `RequestFirmwareData` exchange of each component.
- `on-device` boots an image that tests itself and waits for it to exit with
  PASS or FAIL. OpenPRoT runs such images with `caliptra_on_device_test` and
  has more of them. The eight `on-device` scenarios in the table are the ones
  run here so far.

The page shows the driver's steps, the messages it exchanges, and the UART
output of Caliptra and the MCU, with the ANSI colors of OpenPRoT's log lines.
A message of more than 64 bytes is collapsed to its first 16 bytes; clicking
it shows all of them.

The `spdm` scenario also shows each certificate of the chain: its subject,
issuer, validity, key type, and whether its signature verified. Clicking
"Details" adds the serial number, the public key and the extensions, with the
TCG DICE ones decoded (`tcg-dice-TcbInfo`, `tcg-dice-MultiTcbInfo`,
`tcg-dice-Ueid`). The "Download PEM" link saves the certificate.

A decoded TCB info has a security version number (SVN). In its FMC alias and
runtime alias certificates, Caliptra writes an SVN n as 256 + n, which always
takes two bytes, so SVN 0 shows there as 256.

Below the driver's steps, a "Certificate chain analysis" panel offers what
[caliptra-dpe's certificate tool](https://github.com/chipsalliance/caliptra-dpe/tree/main/tools)
reads from the same certificates: a summary of the chain, a graph of its TCB
contexts, and each certificate's contents, including how Caliptra's ROM
computes the measurements in the FMC alias certificate. The tool does not
check signatures. The panel is closed until the reader opens it. Opening it
loads the tool, and [marked](https://marked.js.org/) and
[Mermaid](https://mermaid.js.org/) from the jsDelivr CDN to render the tool's
Markdown and its graph. If marked does not load, the page shows the Markdown
as text, and if Mermaid does not load, it shows the graph's source.

A table on the page lists each image, the sources it was built from, and the
version of those sources (see [Sources and versions](#sources-and-versions)).
`?scenario=<id>` selects a scenario and `&run` starts it, e.g.
`http://localhost:8080/?scenario=spdm&run`.

### Sending requests

After the `runtime` or the `spdm` scenario has passed, the device keeps its
state and the page offers a form that sends it requests. The form has MCTP
control and SPDM requests to choose from, and takes any MCTP message type and
bytes. The response appears under the request, with its fields decoded, and
the exchange is also a new step of the driver. The emulator runs until the
device has answered, or for 10 million cycles if it does not answer.

The SPDM responder keeps the state of the connection, so a request out of
order is refused: `GET_DIGESTS` needs `GET_VERSION`, `GET_CAPABILITIES` and
`NEGOTIATE_ALGORITHMS` first. Set Endpoint ID moves the device to another
endpoint ID, and the host then sends to that one. The page does not check
signatures in the responses and does not encrypt requests.

### Decoding messages

The page decodes MCTP control and SPDM messages into their fields: the request
in the form as it is written, the response, and every such message in the
driver's steps ("Decoded"). The decoder (`emulator/src/decode.rs`) shows a
message that breaks the specification as far as it can read it. It says where
a message ends early and lists bytes that it does not know as "More bytes".

It decodes the messages that OpenPRoT's responders support, in the layouts of
SPDM 1.2 to 1.4. For the sizes of hashes, keys and signatures it takes the
responder's algorithms, SHA-384 and P-384. Other message types, such as PLDM,
show as bytes.

### Tampering

"Tamper with" flips one bit in the middle of an image before the run. The run
then fails, and the page shows who noticed. `&tamper=<name>` selects it in the
URL.

| Name | What changes | What happens |
| --- | --- | --- |
| `mcu-fw` | MCU firmware | Caliptra does not authorize it, and the MCU ROM stops |
| `caliptra-fw` | Caliptra firmware bundle | Caliptra's ROM rejects the runtime, and the MCU ROM stops |
| `soc-manifest` | SoC manifest | Caliptra rejects a signature in it, and the MCU ROM stops |
| `reference` | the MCU firmware that the `spdm` driver expects | the device boots, every signature verifies, and the measurement does not match |
| `update-mcu-fw` | MCU firmware that `pldm` sends | the device finds that it does not match the manifest |
| `update-soc-manifest` | SoC manifest that `pldm` sends | Caliptra rejects it |

When the MCU ROM stops with a fatal error, the page also shows Caliptra's own
error and its name in caliptra-sw. Caliptra has no error of its own for MCU
firmware that it does not authorize: it reports
`IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH`, as for a changed Caliptra
runtime.

## How it works

`build.sh` builds each scenario's image with Bazel in an OpenPRoT checkout, as
`<image>_image_emulator`: the image signed for the emulator, with the Caliptra
ROM and firmware, the MCU ROM and the SoC manifest that boot it. These are the
files OpenPRoT's own emulator tests boot.

The emulator is caliptra-mcu-sw's `ModelEmulated`, which OpenPRoT's host tests
also use. The page runs the emulator in its one thread and cannot open
sockets, so two things differ from those tests:

- The host reaches the MCU's I3C target through its queues in the emulator
  (`emulator/src/i3c.rs`), where the host tests use a TCP socket and a
  controller thread.
- A driver is an `async fn`. The page runs the emulator for 30 ms in each
  animation frame, and the driver is polled every 500 cycles, so a driver
  waits by awaiting and the page stays responsive. `emulator/src/host.rs` has
  what a driver can await: a number of cycles, a line in the log, the end of
  the boot, the firmware's exit.

## Building

Requirements: rustup, [wasm-pack](https://rustwasm.github.io/wasm-pack/),
Bazel (or Bazelisk), Python 3 and git.

```sh
./build.sh
cd www && python3 -m http.server 8080
```

`scenarios.json` pins an OpenPRoT revision. `build.sh` clones OpenPRoT into
`~/.cache/openprot-wasm`, checks out that revision and builds the firmware
there. To build the firmware in your own checkout instead, at its current
revision:

```sh
OPENPROT_DIR=~/openprot ./build.sh
```

The build does not modify the checkout's sources. `SCENARIOS="spdm flash"`
builds some of the scenarios, and `SKIP_FIRMWARE=1` rebuilds the emulator
only.

The output goes to `www/`: `images/` (the boot files, named by content, so
scenarios share the ROMs and the Caliptra firmware), `scenarios.json` (the
scenarios, their images and the sources of the images), `pkg/` (the emulator
and caliptra-dpe's certificate tool, each a WASM module) and
`build-info.json` (the sources of the two modules).

`build.sh` pins the caliptra-dpe revision of the certificate tool
(`CALIPTRA_DPE_REV`). It checks that revision out next to the OpenPRoT
checkout and builds its `tools` crate with wasm-pack.

## Publishing

The site is at <https://swenson.github.io/openprot-wasm/>, on GitHub Pages.

A push to `main` publishes it. The workflow in `.github/workflows/pages.yml`
builds the site, runs the host tests and the browser test, and deploys `www/`
to GitHub Pages. It also builds and tests every pull request, without
deploying. The repository's Pages source is set to GitHub Actions, and its
`github-pages` environment allows deployments from `main`.

## Testing

After `./build.sh`:

```sh
# Host: run every built scenario on the same emulator and drivers, natively,
# tamper with the images of spdm and pldm, and send requests to the runtime
# image.
(cd emulator && cargo test)

# Browser: serve www/, open the page in headless Firefox and run every
# scenario, the tampering and the requests through the page. Needs Node 22+
# and Firefox; no npm packages.
# --scenario spdm runs one; --out DIR saves each run's UART output, page state
# and a screenshot.
node tests/browser/scenario-test.mjs
```

`SCENARIOS="spdm"` limits the `cargo test` run to some scenarios. Before sending
changes, run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
and `cargo clippy --target wasm32-unknown-unknown -- -D warnings` in
`emulator/`.

All eleven scenarios pass on the host and in Firefox. A scenario runs for 16 to
34 million emulated cycles, and `pldm` for 41 million. Headless Firefox ran
2.2 to 2.5 million cycles per second on the machine this was developed on. A
scenario took 7 to 15 seconds, and `pldm` 19 seconds.

## Benchmarks

`tests/bench/scenario-bench.mjs` runs the scenarios on the emulator's WASM
module in Node (V8), with no page around them. It prints each scenario's
emulated cycles, its time and its speed in MHz (million emulated cycles per
second).

```sh
# --scenario spdm runs one; --runs N sets the runs per scenario, of which the
# best is reported; --pkg DIR benchmarks another build of the module.
node tests/bench/scenario-bench.mjs
```

`cargo test -- --nocapture` prints the time and the speed of each scenario on
the host. The browser test prints the page's speed for each scenario, which
the page shows next to the cycle count, and its animation frames per second.

## Adding a scenario

For an image that tests itself, add an entry to `scenarios.json` with the
`on-device` driver, for example:

```json
{
  "id": "wdt",
  "title": "Watchdog driver",
  "description": "What the page says about the scenario.",
  "image": "//product/caliptra_mcu/tests/wdt:wdt",
  "driver": "on-device"
}
```

`image` is the label of a `veer_system_image` or `veer_unittest_image`. A
scenario can also name an `update_image`. `build.sh` then builds that image
too, and the driver gets its SoC manifest and its MCU firmware from
`host.update_images()`.

For a test with a host side, port the host test to a driver.
`emulator/src/scenarios/spdm.rs` is an example.

1. Add a module in `emulator/src/scenarios/` with an
   `async fn run(host: Host) -> Result<(), String>` and a `DRIVER` constant,
   and list it in `DRIVERS` in `emulator/src/scenarios/mod.rs`. Set `console`
   if the device still answers MCTP requests when the driver has passed.
2. The page lists a driver's progress as named steps. Call `host.step(name)`
   when the driver starts one, `host.note(...)` to remark on it, and
   `host.message(...)` for each message sent or received.
   `host.progress(...)` shows how far a transfer is, and
   `host.certificate(...)` shows a certificate that `x509::describe` has
   parsed. An `Err` fails the step the driver is in.
3. Use `MctpHost` (`emulator/src/mctp.rs`) to exchange MCTP messages
   (`request` sends a request, `receive_request` and `respond` answer one
   that the device sends), or
   `I3cHost` for raw I3C transfers. `host.with_model(...)` gives the hardware
   model for anything else (mailboxes, MCI registers).
4. Name the driver in the scenario's entry in `scenarios.json`.

## Layout

- `scenarios.json`: the scenarios and the OpenPRoT revision they are built
  from.
- `build.sh`, `tools/build-scenarios.py`: the build. `bazel/` is a small Bazel
  module that the build passes to Bazel with `--inject_repository`, which adds
  no file to the OpenPRoT checkout. Its aspect puts an image's boot files in
  an output group, because `bazel build` of a `caliptra_mcu_image` alone
  builds only the `.boot_env` file.
- `emulator/`: the Rust crate. `machine.rs` is the emulator and the driver
  runner, `host.rs` the driver's view of it, `i3c.rs` and `mctp.rs` the host's
  transports, `x509.rs` the certificate parser, `appraisal.rs` the comparison
  of measurements with the images, `console.rs` the requests from the page,
  `decode.rs` the decoder of MCTP control and SPDM messages,
  `scenarios/` the drivers, and `lib.rs` the JavaScript API.
  `cfi-shim/` stands in for caliptra-cfi-lib, whose inline assembly does not
  build for wasm32.
- `www/`: the page (`index.html`, `app.js`, `style.css`) and the build output.
  `app.js` names the versions of marked and Mermaid that the certificate
  chain analysis loads.
- `tests/browser/`: the browser test and its WebDriver BiDi harness.
- `tests/bench/`: the benchmark of the WASM module in Node.
- `.github/workflows/pages.yml`: builds, tests and deploys the site.

## Sources and versions

At the OpenPRoT revision that `scenarios.json` pins (`38af97e8`), a scenario
runs:

- the Caliptra ROM, FMC and runtime built from caliptra-sw `757b7445`, the
  Caliptra 2.1 revision that caliptra-mcu-sw's `main-2.1` branch pins;
- the MCU ROM built from caliptra-mcu-sw `47d6c1bd` on `main-2.1`;
- the scenario's OpenPRoT image as the MCU firmware.

OpenPRoT compiles all of them itself, with Bazel. The caliptra-sw and
caliptra-mcu-sw revisions are its pins in `third_party/caliptra/versions.bzl`.

| Image | Built from | Source version |
| --- | --- | --- |
| Caliptra ROM | chipsalliance/caliptra-sw `757b7445` | 2.1.3 |
| Caliptra FMC | chipsalliance/caliptra-sw `757b7445` | 2.1.5 |
| Caliptra runtime | chipsalliance/caliptra-sw `757b7445` | 2.1.5 |
| MCU ROM | chipsalliance/caliptra-mcu-sw `47d6c1bd` | has none |
| MCU firmware | [OpenPRoT/openprot](https://github.com/OpenPRoT/openprot) `38af97e8` | has none |

The OpenPRoT revision identifies the MCU firmware.

The source version of the ROM, the FMC and the runtime is each one's constant
in caliptra-sw's `builder/src/version.rs` (`ROM_VERSION_*`, `FMC_VERSION_*`
and `RUNTIME_VERSION_*`). OpenPRoT stamps the images with these constants, and
the ROM, the FMC and the runtime report them in Caliptra's `CPTRA_FW_REV_ID`
registers. The images are not caliptra-sw's released binaries, and
`757b7445` has no release tag.

caliptra-mcu-sw releases its ROM and its runtime separately, as a ROM SDK
(tags `rom-sdk-*`) and a Runtime SDK (tags `rt-sdk-*`). OpenPRoT pins a
`main-2.1` revision with no tag, and the MCU ROM has no version number, so
the revision is what identifies the MCU ROM.

`build.sh` reads the pins and the source versions from the OpenPRoT checkout,
and the page lists them under "Images and versions".

The emulator, which runs these images, is built from these revisions:

| Part of the emulator | Repository | Revision |
| --- | --- | --- |
| MCU and subsystem model | chipsalliance/caliptra-mcu-sw `main-2.1` | `47d6c1bd` |
| Caliptra core model | [swenson/caliptra-sw](https://github.com/swenson/caliptra-sw/tree/wasm32-2.1-pr4500) `wasm32-2.1-pr4500` | `feb0aef9` |

The caliptra-mcu-sw revision is OpenPRoT's pin. The caliptra-sw branch is
`757b7445`, the revision the images are built from, with the emulator speedup
of chipsalliance/caliptra-sw#4500 cherry-picked. caliptra-sw `main` has that
speedup, but its emulator stops when firmware starts an ML-KEM operation, or
an ML-DSA key generation or signing, without writing `ABR_ENTROPY` first
(#4479). The Caliptra ROM of `757b7445` does not write it.

caliptra-mcu-sw takes its caliptra-sw crates from a submodule at the
revision for the latest Caliptra hardware. `emulator/Cargo.toml` patches them
to the branch above, and `emulator/.cargo/config.toml` sets
`CALIPTRA_HW_REV=2.1`, as OpenPRoT's build does. OpenPRoT's own tests run the
images on the emulator at its pins, patched further (see Limits), so a result
here can differ from theirs.

## Limits

- OpenPRoT patches its emulator so that a host test can fill and drain the
  recovery FIFO (`emulator_i3c_recovery_fifo.patch`).
  `//product/caliptra_mcu/tests/ocp_recovery` needs that patch, and this emulator does
  not have it.
- Caliptra and the MCU print to one UART stream, so lines that they print at
  the same time interleave. `Host::wait_for_log` therefore also accepts a
  line that has characters of another line mixed into it.
- The `spdm` and `pldm` drivers follow the host tests at the pinned OpenPRoT
  revision. When a test changes, its driver has to follow. The `pldm` host
  file also has a second test, in which the device gives up on a request
  that the update agent never answers. It has no driver.
- OpenPRoT's other host-driven VeeR tests have no driver yet: `mctp_i3c`,
  `i3c_service`, `rx_timing`, `mcu_mbox` and `ocp_recovery`.
- The `spdm` driver does not identify the device. The chain has no
  certificate of the IDevID, so the driver takes the LDevID certificate as it
  is. The comparison of the measurements shows what the device runs, for a
  reader who trusts that certificate.
- The certificate chain analysis is the output of caliptra-dpe's tool as it
  is, written for that tool's own page. Its graph needs a recent Mermaid:
  Mermaid 10.9.1 and 11.4.1 report a syntax error for it, and 12.3.0 draws it.
- The firmware device of the `pldm` scenario stages the update in the
  emulator's external test SRAM, which no hardware has. The driver sends the
  two components as they are, not as a PLDM firmware update package.
