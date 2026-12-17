// Licensed under the Apache-2.0 license
//
// The page: pick a scenario, boot its images in the emulator, and show the
// host driver's steps and the UART output as it runs.
//
// build.sh writes what this loads: scenarios.json and images/ (the firmware
// of each scenario), pkg/ (the emulator, with the host drivers built in, and
// caliptra-dpe's certificate tool) and build-info.json.
//
// URL parameters: ?scenario=<id> selects a scenario, &tamper=<name> what to
// tamper with (see TAMPERS), and &run starts it.

import init, { Emulator, decode_message } from "./pkg/openprot_wasm.js";

const $ = (id) => document.getElementById(id);
const scenarioSelect = $("scenario");
const tamperSelect = $("tamper");
const tamperDescriptionEl = $("tamper-description");
const runButton = $("run");
const pauseButton = $("pause");
const statusEl = $("status");
const statsEl = $("stats");
const descriptionEl = $("description");
const imageEl = $("image");
const errorEl = $("error");
const stepsEl = $("steps");
const stepsEmptyEl = $("steps-empty");
const consoleEl = $("console");
const presetSelect = $("console-preset");
const consoleTypeEl = $("console-type");
const consoleBytesEl = $("console-bytes");
const consoleSendButton = $("console-send");
const consoleErrorEl = $("console-error");
const consoleRequestEl = $("console-request");
const consoleResponseEl = $("console-response");
const uartEl = $("uart");
const imagesBody = $("images").tBodies[0];
const analysisEl = $("analysis");
const analysisSourceEl = $("analysis-source");
const analysisDetailsEl = $("analysis-details");
const analysisBodyEl = $("analysis-body");

// The emulator runs in the page's thread. Each animation frame runs it in
// batches until this much time has passed, so the page redraws and takes
// input about 30 times a second.
const FRAME_BUDGET_MS = 30;
const BATCH_CYCLES = 2_000;

// The UART pane keeps this many characters.
const MAX_UART_CHARS = 400_000;

// www/scenarios.json and www/build-info.json.
let manifest = null;
let buildInfo = null;
let scenarios = [];
let emulator = null;
let running = false;
let finished = false;
// Whether the device has a request of the reader to answer, and whether the
// emulator stops when it has.
let requestPending = false;
let stopAfterRequest = false;
// The MCTP message type of that request.
let consoleTypeSent = 0;
let currentStep = null;
let startedAt = 0;
let runId = 0;

const imageCache = new Map();

async function fetchJson(path) {
  const response = await fetch(path, { cache: "no-cache" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response.json();
}

async function fetchImage(info) {
  if (!imageCache.has(info.path)) {
    const response = await fetch(info.path);
    if (!response.ok) throw new Error(`${info.path}: HTTP ${response.status}`);
    imageCache.set(info.path, new Uint8Array(await response.arrayBuffer()));
  }
  return imageCache.get(info.path);
}

function selectedScenario() {
  return scenarios.find((s) => s.id === scenarioSelect.value);
}

// What the reader can change before a run, by the name that the emulator
// takes. The emulator flips one bit in the middle of the image.
const TAMPERS = {
  "mcu-fw": {
    label: "MCU firmware",
    description:
      "One bit of the MCU firmware is flipped before the boot. Its digest is then not the one in the SoC manifest, " +
      "so Caliptra does not let the MCU run it. Caliptra reports the same error as for a changed runtime of its own.",
  },
  "caliptra-fw": {
    label: "Caliptra firmware",
    description:
      "One bit of Caliptra's runtime is flipped before the boot. Its digest is then not the one in the signed " +
      "manifest of the firmware, so Caliptra's ROM does not run it.",
  },
  "soc-manifest": {
    label: "SoC manifest",
    description:
      "One bit of the SoC manifest is flipped before the boot. A signature in it then does not verify, so Caliptra " +
      "does not accept the manifest.",
  },
  reference: {
    label: "The verifier's expected MCU firmware",
    description:
      "The device boots unchanged. One bit is flipped in the copy of the MCU firmware that the host driver computes " +
      "its expected value from, so to the driver the device runs signed firmware that is not the expected build. " +
      "Every signature verifies, and the comparison of the measurements fails.",
    applies: (scenario) => scenario.driver === "spdm",
  },
  "update-mcu-fw": {
    label: "MCU firmware of the update",
    description:
      "One bit of the new MCU firmware is flipped before the host sends it. The device finds that it does not match " +
      "the SoC manifest of the update and reports that the verification failed.",
    applies: (scenario) => scenario.update,
  },
  "update-soc-manifest": {
    label: "SoC manifest of the update",
    description:
      "One bit of the new SoC manifest is flipped before the host sends it. Caliptra does not accept it, and the " +
      "device reports that the verification failed.",
    applies: (scenario) => scenario.update,
  },
};

// Offers what can be tampered with in the selected scenario, and selects
// `name` if it is there.
function showTampers(name) {
  const scenario = selectedScenario();
  tamperSelect.replaceChildren(new Option("Nothing", ""));
  for (const [value, { label, applies }] of Object.entries(TAMPERS)) {
    if (!applies || applies(scenario)) tamperSelect.append(new Option(label, value, false, value === name));
  }
  showTamper();
}

function showTamper() {
  const name = tamperSelect.value;
  tamperDescriptionEl.hidden = !name;
  tamperDescriptionEl.textContent = TAMPERS[name]?.description ?? "";
  const url = new URL(location.href);
  if (name) url.searchParams.set("tamper", name);
  else url.searchParams.delete("tamper");
  history.replaceState(null, "", url);
}

function setStatus(state, label) {
  statusEl.dataset.state = state;
  statusEl.textContent = label;
}

function showError(message) {
  errorEl.textContent = message;
  errorEl.hidden = !message;
}

function showScenario() {
  const scenario = selectedScenario();
  descriptionEl.textContent = scenario.description;
  imageEl.replaceChildren("Host driver ", code(scenario.driver), ".");
  showImages();
  const url = new URL(location.href);
  url.searchParams.set("scenario", scenario.id);
  history.replaceState(null, "", url);
}

function code(text) {
  const el = document.createElement("code");
  el.textContent = text;
  return el;
}

function link(href, text) {
  const el = document.createElement("a");
  el.href = href;
  el.textContent = text;
  return el;
}

// -------------------------------------------------------- images and versions

// A link to a commit, labelled with its short hash.
function commit(source) {
  return link(`${source.repo}/commit/${source.rev}`, source.rev.slice(0, 8));
}

function imageRow(name, source, sourceVersion) {
  const row = imagesBody.insertRow();
  const head = document.createElement("th");
  head.scope = "row";
  head.textContent = name;
  row.append(head);
  row.insertCell().append(...source);
  row.insertCell().textContent = sourceVersion;
}

// Lists the images of the selected scenario, with the sources they were
// built from.
function showImages() {
  const scenario = selectedScenario();
  const { caliptra, openprot } = manifest;
  imagesBody.replaceChildren();

  const stages = { rom: "Caliptra ROM", fmc: "Caliptra FMC", runtime: "Caliptra runtime" };
  for (const [stage, name] of Object.entries(stages)) {
    const version = caliptra.caliptra_sw.source_versions?.[stage] ?? "Not known";
    imageRow(name, ["caliptra-sw ", commit(caliptra.caliptra_sw)], version);
  }

  const mcuRom = ["caliptra-mcu-sw ", commit(caliptra.caliptra_mcu_sw)];
  if (caliptra.caliptra_mcu_sw.release_tag) mcuRom.push(", tag ", code(caliptra.caliptra_mcu_sw.release_tag));
  imageRow("MCU ROM", mcuRom, "Has none");

  const firmware = ["OpenPRoT ", commit(openprot)];
  if (openprot.rev !== openprot.pinned_rev) firmware.push(" (not the pinned revision)");
  if (openprot.modified) firmware.push(" with local changes");
  firmware.push(", ", code(scenario.image), `, ${scenario.images.mcu_fw.size.toLocaleString()} bytes`);
  imageRow("MCU firmware", firmware, "Has none");

  if (scenario.update) {
    const size = scenario.update.mcu_fw.size.toLocaleString();
    const updated = ["OpenPRoT ", commit(openprot), ", ", code(scenario.update.image), `, ${size} bytes`];
    imageRow("MCU firmware of the update", updated, "Has none");
  }
}

function showEmulatorSources() {
  if (!buildInfo) return;
  $("emulator-sources").replaceChildren(
    "The emulator that runs them is built from caliptra-mcu-sw ",
    commit(buildInfo.caliptra_mcu_sw),
    " and caliptra-sw ",
    commit(buildInfo.caliptra_sw),
    ".",
  );
}

// ---------------------------------------------------------------- host steps

function setStepState(step, state) {
  step.dataset.state = state;
  step.querySelector(".step-mark").textContent = { running: "…", passed: "✓", failed: "✗", done: "•" }[state];
}

function addStep(event) {
  if (currentStep?.dataset.state === "running") setStepState(currentStep, "passed");
  const step = document.createElement("li");
  step.className = "step";
  step.innerHTML =
    '<div class="step-head"><span class="step-mark" aria-hidden="true"></span>' +
    '<span class="step-name"></span><span class="step-cycle"></span></div>' +
    '<div class="step-body"></div>';
  step.querySelector(".step-name").textContent = event.name;
  step.querySelector(".step-cycle").textContent = `cycle ${event.cycle.toLocaleString()}`;
  setStepState(step, "running");
  stepsEl.append(step);
  currentStep = step;
  stepsEmptyEl.hidden = true;
}

function addToStep(el) {
  if (currentStep) currentStep.querySelector(".step-body").append(el);
}

function addNote(text) {
  addToStep(el("p", "", text));
  if (requestPending) consoleResponseEl.append(el("p", "", text));
}

// A message of more bytes than MAX_SHOWN_BYTES is collapsed to its first
// SUMMARY_BYTES.
const MAX_SHOWN_BYTES = 64;
const SUMMARY_BYTES = 16;

// Hex digits as bytes separated by spaces.
function spacedHex(hex) {
  return hex.replace(/../g, "$& ").trim();
}

// The MCTP message types that the emulator decodes, by the protocol of an
// event.
const DECODED_TYPES = { "MCTP control": 0, SPDM: 5 };

function addMessage(event) {
  const message = messageNode(event);
  const type = DECODED_TYPES[event.protocol];
  if (type !== undefined) {
    const decoded = el("details", "decoded-details", el("summary", "", "Decoded"));
    decoded.addEventListener("toggle", () => decoded.append(decodedTable(type, parseHex(event.bytes))), { once: true });
    message.append(decoded);
  }
  addToStep(message);
  if (requestPending && event.direction === "rx") {
    consoleResponseEl.append(messageNode(event), decodedTable(consoleTypeSent, parseHex(event.bytes)));
  }
}

// The head of a message and its bytes.
function messageNode(event) {
  const message = document.createElement("div");
  message.className = "message";
  message.dataset.direction = event.direction;
  const head = document.createElement("div");
  head.className = "message-head";
  const arrow = event.direction === "tx" ? "→" : "←";
  const length = event.bytes.length / 2;
  head.textContent = `${arrow} ${event.protocol} ${event.name} (${length} bytes)`;
  message.append(head);
  message.append(bytesNode(event.bytes));
  return message;
}

// Bytes in hex. Many bytes show the first ones and open to show all of them.
function bytesNode(hex) {
  if (hex.length / 2 <= MAX_SHOWN_BYTES) return code(spacedHex(hex));
  const summary = el("summary", "", `${spacedHex(hex.slice(0, 2 * SUMMARY_BYTES))} …`);
  return el("details", "", summary, code(spacedHex(hex)));
}

// A table of the fields of `message`, the bytes after the type byte of an
// MCTP message of type `type`.
function decodedTable(type, message) {
  const table = el("table", "images decoded");
  const body = table.createTBody();
  for (const { name, bytes, meaning } of JSON.parse(decode_message(type, message)).fields) {
    const row = body.insertRow();
    row.append(el("th", "", name));
    if (meaning) {
      row.insertCell().append(meaning);
      row.insertCell().append(bytes ? bytesNode(bytes) : "");
    } else {
      // Data such as a hash takes the place of the meaning too.
      const cell = row.insertCell();
      cell.colSpan = 2;
      cell.append(bytesNode(bytes));
    }
  }
  return el("div", "table-wrap", table);
}

// A value that the driver computed or checked, in hex.
function addValue(event) {
  const value = el("div", "message value", el("div", "message-head", `${event.name} (${event.bytes.length / 2} bytes)`));
  value.append(code(spacedHex(event.bytes)));
  addToStep(value);
}

// An element with a class and children (nodes or strings).
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

// A definition list of [label, value] rows. A value is a node, a string or
// an array of them.
function fieldList(rows, className = "fields") {
  const list = el("dl", className);
  for (const [label, value] of rows) list.append(el("dt", "", label), el("dd", "", ...[value].flat()));
  return list;
}

// A subject or issuer name: the common name, then the other attributes.
function nameNode(attributes) {
  return el(
    "div",
    "",
    ...attributes.map(({ label, value }) =>
      label === "CN" ? el("div", "cert-cn", value) : el("div", "cert-attr", `${label} `, code(value)),
    ),
  );
}

// "2023-01-01T00:00:00Z" as "2023-01-01 00:00:00 UTC".
function utc(time) {
  return time.replace("T", " ").replace("Z", " UTC");
}

// A certificate with this end date has no expiry date (RFC 5280).
const NO_EXPIRY = "9999-12-31T23:59:59Z";

// A data URL of the PEM encoding of a certificate, from its DER in hex.
function pemUrl(derHex) {
  const der = String.fromCharCode(...derHex.match(/../g).map((byte) => parseInt(byte, 16)));
  const lines = btoa(der).match(/.{1,64}/g).join("\n");
  const pem = `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`;
  return `data:application/x-pem-file;base64,${btoa(pem)}`;
}

function extensionNode(extension) {
  const head = el("div", "cert-ext-head", extension.name);
  if (extension.critical) head.append(" ", el("span", "cert-tag", "critical"));
  if (extension.name !== extension.oid) head.append(" ", el("span", "cert-oid", extension.oid));
  return el(
    "div",
    "cert-ext",
    head,
    ...extension.groups.map((group) =>
      fieldList(
        group.map(({ label, value }) => [label, code(value)]),
        "fields stacked",
      ),
    ),
  );
}

// A card for a certificate: its names, validity, key and signature, with the
// rest of its contents behind "Details".
function addCertificate(event) {
  const certificate = event.certificate;
  const title = `${event.name[0].toUpperCase()}${event.name.slice(1)} certificate`;
  const valid =
    certificate.not_after === NO_EXPIRY
      ? `From ${utc(certificate.not_before)}, with no expiry date`
      : `${utc(certificate.not_before)} to ${utc(certificate.not_after)}`;
  const check = el("span", "cert-check", certificate.signature_check.text);
  check.dataset.verified = certificate.signature_check.verified;

  const details = el(
    "details",
    "cert-details",
    el("summary", "", "Details"),
    fieldList(
      [
        ["Serial number", code(certificate.serial)],
        ["SHA-256 fingerprint", code(certificate.sha256)],
        ["Public key", code(certificate.public_key.bytes)],
      ],
      "fields stacked",
    ),
    el("div", "cert-ext-title", "Extensions"),
    ...certificate.extensions.map(extensionNode),
  );
  const download = el("a", "cert-download", "Download PEM");
  download.href = pemUrl(certificate.der);
  download.download = `${event.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}.pem`;
  addToChain(certificate.der);

  addToStep(
    el(
      "div",
      "certificate",
      el(
        "div",
        "cert-head",
        el("span", "cert-title", title),
        el("span", "cert-size", `${certificate.der.length / 2} bytes`),
      ),
      fieldList([
        ["Subject", nameNode(certificate.subject)],
        ["Issuer", nameNode(certificate.issuer)],
        ["Valid", valid],
        ["Key", certificate.public_key.algorithm],
        ["Signature", [`${certificate.signature_algorithm}. `, check]],
      ]),
      details,
      download,
    ),
  );
}

// What each verdict of the appraisal says in the table.
const VERDICTS = {
  match: "As expected",
  mismatch: "Not the expected value",
  missing: "Missing",
  no_reference: "No expected value",
};

// A table that compares the device's measurements with the expected ones.
function addAppraisal(event) {
  const table = el("table", "images appraisal");
  const body = table.createTBody();
  for (const { component, evidence, verdict, measured, expected } of event.findings) {
    const row = body.insertRow();
    row.dataset.verdict = verdict;
    const cell = row.insertCell();
    cell.append(el("div", "component", component), el("div", "meta", evidence));
    if (verdict === "mismatch") {
      const digests = [
        ["Measured", code(measured)],
        ["Expected", code(expected)],
      ];
      cell.append(fieldList(digests));
    } else {
      cell.append(code(measured ?? expected));
    }
    row.insertCell().append(el("span", "verdict", VERDICTS[verdict]));
  }
  addToStep(el("div", "table-wrap", table));
}

// ------------------------------------------------- certificate chain analysis

// caliptra-dpe's certificate tool describes the chain that a driver reports:
// a summary, a graph of the TCB contexts and the contents of each
// certificate. The tool is its own WASM module and returns Markdown, with the
// graph as Mermaid source. A run that reports a certificate shows the panel,
// closed. The page loads the tool, and marked and Mermaid to render its
// output, when the reader opens it.

const CERT_TOOL = "./pkg/caliptra_dpe_tools.js";
const MARKED = "https://cdn.jsdelivr.net/npm/marked@12.0.2/lib/marked.esm.js";
const MERMAID = "https://cdn.jsdelivr.net/npm/mermaid@12.3.0/dist/mermaid.esm.min.mjs";

// The certificates of this run as DER, in the order the driver reported them.
let chain = [];
// How many certificates the analysis in the panel covers.
let analyzed = 0;
let analysisTimer = 0;
let certTool = null;

function resetAnalysis() {
  chain = [];
  analyzed = 0;
  clearTimeout(analysisTimer);
  analysisEl.hidden = true;
  analysisDetailsEl.open = false;
  analysisBodyEl.replaceChildren();
}

// Adds a certificate, DER in hex, to the chain of this run.
function addToChain(derHex) {
  if (chain.length === 0) {
    const note = el("p", "", "The ", link("#analysis", "certificate chain analysis"), " below describes these certificates.");
    addToStep(note);
  }
  chain.push(Uint8Array.from(derHex.match(/../g), (byte) => parseInt(byte, 16)));
  analysisEl.hidden = false;
  scheduleAnalysis();
}

// Runs the analysis if the panel is open and does not cover the chain. A
// driver reports the certificates of a chain one after another, so the
// analysis runs once the events of this frame are shown.
function scheduleAnalysis() {
  if (!analysisDetailsEl.open || analyzed === chain.length) return;
  clearTimeout(analysisTimer);
  const id = runId;
  analysisTimer = setTimeout(() => showAnalysis(id), 0);
}

function loadCertTool() {
  certTool ??= import(CERT_TOOL).then(async (tool) => {
    await tool.default();
    return tool;
  });
  return certTool;
}

function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

// The tool's Markdown as HTML. The Markdown has text from the certificates,
// so HTML in it is shown as text, except the line breaks that the tool
// writes in table cells, and a link is shown as its text.
async function markdownToHtml(markdown) {
  const { Marked } = await import(MARKED);
  const marked = new Marked({
    renderer: {
      html: (html) => (/^<br\s*\/?>$/.test(html.trim()) ? "<br>" : escapeHtml(html)),
      link: (href, title, text) => text,
      image: (href, title, text) => escapeHtml(text),
      code: (text, language) => (language === "mermaid" ? `<pre class="mermaid">${escapeHtml(text)}</pre>` : false),
    },
  });
  return marked.parse(markdown);
}

async function showAnalysis(id) {
  const certificates = chain.length;
  if (analyzed === 0) analysisBodyEl.replaceChildren(el("p", "meta", "Loading the certificate tool."));
  analyzed = certificates;
  let markdown;
  try {
    const tool = await loadCertTool();
    const der = new Uint8Array(chain.reduce((length, certificate) => length + certificate.length, 0));
    let offset = 0;
    for (const certificate of chain) {
      der.set(certificate, offset);
      offset += certificate.length;
    }
    markdown = tool.render_dpe_cert_markdown(der);
  } catch (e) {
    if (id !== runId || certificates !== chain.length) return;
    analysisBodyEl.replaceChildren(el("p", "meta", `Could not run the certificate tool: ${e}`));
    return;
  }

  let html = null;
  try {
    html = await markdownToHtml(markdown);
  } catch {
    // Without marked the page shows the Markdown as text.
  }
  // A run or an analysis of more certificates that started since has the
  // panel.
  if (id !== runId || certificates !== chain.length) return;
  if (html === null) analysisBodyEl.replaceChildren(el("pre", "analysis-text", markdown));
  else analysisBodyEl.innerHTML = html;

  const graphs = [...analysisBodyEl.querySelectorAll("pre.mermaid")];
  if (graphs.length === 0) return;
  try {
    const mermaid = (await import(MERMAID)).default;
    const dark = matchMedia("(prefers-color-scheme: dark)").matches;
    mermaid.initialize({ startOnLoad: false, theme: dark ? "dark" : "default" });
    if (id === runId && certificates === chain.length) await mermaid.run({ nodes: graphs });
  } catch {
    // Without Mermaid the page shows the graph's source.
  }
}

function showAnalysisSource() {
  if (!buildInfo?.caliptra_dpe) return;
  analysisSourceEl.replaceChildren(
    "caliptra-dpe's certificate tool (caliptra-dpe ",
    commit(buildInfo.caliptra_dpe),
    ") describes the certificates that the host driver received: a summary of the chain, a graph of its TCB " +
      "contexts and the contents of each certificate. It does not check signatures. Opening the analysis loads " +
      "the tool, and marked and Mermaid from jsDelivr to show its output.",
  );
}

// A bar for how far a transfer is. A later event with the same name in the
// same step moves the bar that the first one added.
function showProgress(event) {
  if (!currentStep) return;
  const bars = [...currentStep.querySelectorAll(".progress")];
  let bar = bars.find((node) => node.dataset.name === event.name);
  if (!bar) {
    bar = el("div", "progress", el("div", "progress-label"), document.createElement("progress"));
    bar.dataset.name = event.name;
    addToStep(bar);
  }
  const done = event.done.toLocaleString();
  const total = event.total.toLocaleString();
  bar.querySelector(".progress-label").textContent = `${event.name}: ${done} of ${total} bytes`;
  const meter = bar.querySelector("progress");
  meter.max = event.total;
  meter.value = event.done;
}

function showEvents(events) {
  for (const event of events) {
    if (event.kind === "step") addStep(event);
    else if (event.kind === "note") addNote(event.text);
    else if (event.kind === "progress") showProgress(event);
    else if (event.kind === "message") addMessage(event);
    else if (event.kind === "value") addValue(event);
    else if (event.kind === "certificate") addCertificate(event);
    else if (event.kind === "appraisal") addAppraisal(event);
  }
}

// ------------------------------------------------------------------- console

// Requests for the reader to choose from: the name, the MCTP message type and
// the message after the type byte. The SPDM requests are in the order in which
// a requester sends them.
const PRESETS = {
  "MCTP control": [
    ["Get Endpoint ID", 0, "80 02"],
    ["Get MCTP Version Support", 0, "80 04 ff"],
    ["Get Message Type Support", 0, "80 05"],
    ["Set Endpoint ID to 10", 0, "80 01 00 0a"],
    ["Get Endpoint UUID (not supported)", 0, "80 03"],
  ],
  SPDM: [
    ["GET_VERSION", 5, "10 84 00 00"],
    ["GET_CAPABILITIES", 5, "12 e1 00 00 00 00 00 00 c0 02 02 00 00 04 00 00 00 10 00 00"],
    [
      "NEGOTIATE_ALGORITHMS",
      5,
      "12 e3 03 00 2c 00 01 00 80 00 00 00 02 00 00 00" +
        " 00".repeat(16) +
        " 02 20 10 00 03 20 02 00 05 20 01 00",
    ],
    ["GET_DIGESTS", 5, "12 81 00 00"],
    ["GET_CERTIFICATE, the first 512 bytes", 5, "12 82 00 00 00 00 00 02"],
    ["CHALLENGE", 5, "12 83 00 00" + " 5a".repeat(32)],
    ["GET_MEASUREMENTS", 5, "12 e0 00 ff"],
    ["CHUNK_GET, the first chunk of handle 1", 5, "12 86 00 01 00 00"],
  ],
  Other: [["PLDM GetTID (no service answers)", 1, "80 00 02"]],
};

function setupConsole() {
  for (const [group, presets] of Object.entries(PRESETS)) {
    const options = document.createElement("optgroup");
    options.label = group;
    for (const [name, type, bytes] of presets) {
      const option = new Option(name);
      Object.assign(option.dataset, { type, bytes });
      options.append(option);
    }
    presetSelect.append(options);
  }
  presetSelect.addEventListener("change", showPreset);
  consoleTypeEl.addEventListener("input", showDecodedRequest);
  consoleBytesEl.addEventListener("input", showDecodedRequest);
  consoleEl.addEventListener("submit", (event) => {
    event.preventDefault();
    sendRequest();
  });
  showPreset();
}

function showPreset() {
  const { type, bytes } = presetSelect.selectedOptions[0].dataset;
  consoleTypeEl.value = type;
  consoleBytesEl.value = bytes;
  showConsoleError("");
  showDecodedRequest();
}

// Decodes the request in the form.
function showDecodedRequest() {
  let decoded;
  try {
    decoded = decodedTable(consoleTypeEl.valueAsNumber, parseHex(consoleBytesEl.value));
  } catch (e) {
    decoded = el("p", "meta", e.message);
  }
  consoleRequestEl.replaceChildren(decoded);
}


function showConsoleError(message) {
  consoleErrorEl.hidden = !message;
  consoleErrorEl.textContent = message;
}

// The bytes of `text`: pairs of hex digits, with any white space.
function parseHex(text) {
  const digits = text.replace(/\s+/g, "");
  if (!/^([0-9a-f]{2})*$/i.test(digits)) throw new Error("The message is not pairs of hex digits.");
  return Uint8Array.from(digits.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

// Sends the request in the form. A paused emulator runs until the device has
// answered.
function sendRequest() {
  if (!emulator || requestPending) return;
  const type = consoleTypeEl.valueAsNumber;
  try {
    emulator.send_request(type, parseHex(consoleBytesEl.value));
  } catch (e) {
    showConsoleError(e.message ?? String(e));
    return;
  }
  showConsoleError("");
  requestPending = true;
  consoleTypeSent = type;
  consoleResponseEl.hidden = false;
  consoleResponseEl.replaceChildren(el("h3", "", "Response"));
  consoleSendButton.disabled = true;
  stopAfterRequest = !running;
  if (!running) togglePause();
}

// Ends the step of the reader's request.
function finishRequest() {
  requestPending = false;
  consoleSendButton.disabled = false;
  if (currentStep) setStepState(currentStep, "done");
  consoleResponseEl.scrollIntoView({ block: "nearest" });
  if (stopAfterRequest && running) togglePause();
}

// ---------------------------------------------------------------------- UART

// OpenPRoT's log lines carry ANSI SGR escape sequences (pw_log colors the
// level: dim, bold and the eight foreground colors). The pane renders those,
// plus the bright and background colors, as classes on spans; style.css has
// the palette. Other escape sequences are dropped.

// The end of the last chunk of UART output, if it stopped inside an escape
// sequence.
let uartPartial = "";
// The style that the escape sequences so far have selected.
let uartStyle = { bold: false, dim: false, fg: null, bg: null };
// How many characters the pane holds.
let uartChars = 0;

function resetUart() {
  uartEl.replaceChildren();
  uartPartial = "";
  uartStyle = { bold: false, dim: false, fg: null, bg: null };
  uartChars = 0;
}

// Applies the parameters of one SGR sequence ("2;36" of ESC[2;36m).
function applySgr(params) {
  const codes = params === "" ? [0] : params.split(";").map(Number);
  for (let i = 0; i < codes.length; i++) {
    const code = codes[i];
    if (code === 0) uartStyle = { bold: false, dim: false, fg: null, bg: null };
    else if (code === 1) uartStyle.bold = true;
    else if (code === 2) uartStyle.dim = true;
    else if (code === 22) uartStyle.bold = uartStyle.dim = false;
    else if (code >= 30 && code <= 37) uartStyle.fg = code - 30;
    else if (code >= 90 && code <= 97) uartStyle.fg = code - 90 + 8;
    else if (code === 39) uartStyle.fg = null;
    else if (code >= 40 && code <= 47) uartStyle.bg = code - 40;
    else if (code >= 100 && code <= 107) uartStyle.bg = code - 100 + 8;
    else if (code === 49) uartStyle.bg = null;
    // 256-color and RGB colors are not rendered; skip their arguments.
    else if (code === 38 || code === 48) i += codes[i + 1] === 5 ? 2 : codes[i + 1] === 2 ? 4 : 0;
  }
}

function uartClass() {
  const classes = [];
  if (uartStyle.bold) classes.push("ansi-bold");
  if (uartStyle.dim) classes.push("ansi-dim");
  if (uartStyle.fg !== null) classes.push(`ansi-fg-${uartStyle.fg}`);
  if (uartStyle.bg !== null) classes.push(`ansi-bg-${uartStyle.bg}`);
  return classes.join(" ");
}

// Adds text to the pane in the current style.
function appendUartText(text) {
  // Keep printable text: the firmware's exit status arrives as a raw byte.
  text = text.replace(/[^\x20-\x7e\n\t]/g, "");
  if (!text) return;
  const className = uartClass();
  let span = uartEl.lastElementChild;
  if (!span || span.className !== className) {
    span = document.createElement("span");
    span.className = className;
    uartEl.append(span);
  }
  span.append(text);
  uartChars += text.length;
}

function appendUart(text) {
  if (!text) return;
  text = uartPartial + text;
  uartPartial = "";
  const partial = text.match(/\x1b(\[[0-9;]*)?$/);
  if (partial) {
    uartPartial = partial[0];
    text = text.slice(0, partial.index);
  }
  const atBottom = uartEl.scrollHeight - uartEl.scrollTop - uartEl.clientHeight < 40;

  let last = 0;
  for (const sequence of text.matchAll(/\x1b\[([0-9;]*)([A-Za-z])/g)) {
    appendUartText(text.slice(last, sequence.index));
    if (sequence[2] === "m") applySgr(sequence[1]);
    last = sequence.index + sequence[0].length;
  }
  appendUartText(text.slice(last));

  // Drop the oldest output beyond what the pane keeps.
  while (uartChars > MAX_UART_CHARS) {
    const first = uartEl.firstElementChild;
    const excess = uartChars - MAX_UART_CHARS;
    const length = first.textContent.length;
    if (length <= excess) {
      first.remove();
      uartChars -= length;
    } else {
      first.textContent = first.textContent.slice(excess);
      uartChars -= excess;
    }
  }
  if (atBottom) uartEl.scrollTop = uartEl.scrollHeight;
}

// ------------------------------------------------------------------ run loop

function drain() {
  appendUart(emulator.take_uart());
  showEvents(JSON.parse(emulator.take_events()));
  return JSON.parse(emulator.status());
}

function showStats(status) {
  if (finished) {
    // The emulator may have been paused since, so there is no rate to show.
    statsEl.textContent = `${status.cycles.toLocaleString()} cycles`;
    return;
  }
  const seconds = (performance.now() - startedAt) / 1000;
  const rate = seconds > 0 ? status.cycles / seconds / 1e6 : 0;
  statsEl.textContent = `${status.cycles.toLocaleString()} cycles, ${rate.toFixed(2)} M cycles/s`;
}

function finish(status) {
  finished = true;
  running = false;
  pauseButton.textContent = "Keep running";
  if (status.state === "passed") {
    if (currentStep) setStepState(currentStep, "passed");
    setStatus("passed", "Passed");
    consoleEl.hidden = status.console === "unavailable";
  } else {
    if (currentStep) setStepState(currentStep, "failed");
    setStatus("failed", "Failed");
    showError(status.error);
  }
}

function fail(message) {
  running = false;
  finished = true;
  pauseButton.disabled = true;
  consoleEl.hidden = true;
  if (currentStep) setStepState(currentStep, "failed");
  setStatus("failed", "Failed");
  showError(message);
}

function frame(id) {
  if (!running || id !== runId) return;
  let status;
  try {
    const deadline = performance.now() + FRAME_BUDGET_MS;
    do {
      emulator.run(BATCH_CYCLES);
    } while (performance.now() < deadline);
    status = drain();
  } catch (e) {
    // A panic in the emulator leaves the module unusable.
    emulator = null;
    fail(`The emulator stopped: ${e}`);
    return;
  }
  showStats(status);
  if (!finished && status.state !== "running") {
    finish(status);
    return;
  }
  if (requestPending && status.console !== "busy") finishRequest();
  requestAnimationFrame(() => frame(id));
}

async function start() {
  const id = ++runId;
  running = false;
  finished = false;
  if (emulator) emulator.free();
  emulator = null;
  currentStep = null;
  stepsEl.replaceChildren();
  stepsEmptyEl.hidden = false;
  consoleEl.hidden = true;
  consoleSendButton.disabled = false;
  requestPending = false;
  showConsoleError("");
  consoleResponseEl.hidden = true;
  resetAnalysis();
  resetUart();
  statsEl.textContent = "";
  showError("");
  setStatus("running", "Loading");
  const tamper = tamperSelect.value;
  runButton.textContent = "Restart";
  pauseButton.disabled = true;
  pauseButton.textContent = "Pause";

  const scenario = selectedScenario();
  try {
    const names = ["caliptra_rom", "caliptra_fw", "soc_manifest", "mcu_rom", "mcu_fw"];
    // A scenario with a firmware update also has the SoC manifest and the
    // MCU firmware that its driver sends to the device.
    const update = scenario.update ? [scenario.update.soc_manifest, scenario.update.mcu_fw] : [];
    const [images, [updateManifest, updateFw]] = await Promise.all([
      Promise.all(names.map((name) => fetchImage(scenario.images[name]))),
      Promise.all(update.map(fetchImage)),
    ]);
    if (id !== runId) return;
    emulator = new Emulator(
      ...images,
      scenario.vendor_pk_hash,
      scenario.driver,
      updateManifest,
      updateFw,
      tamper || undefined,
    );
  } catch (e) {
    if (id === runId) fail(`Could not start the scenario: ${e}`);
    return;
  }
  setStatus("running", "Running");
  pauseButton.disabled = false;
  running = true;
  startedAt = performance.now();
  showEvents(JSON.parse(emulator.take_events()));
  requestAnimationFrame(() => frame(id));
}

function togglePause() {
  if (!emulator) return;
  running = !running;
  if (finished) {
    pauseButton.textContent = running ? "Pause" : "Keep running";
  } else {
    pauseButton.textContent = running ? "Pause" : "Resume";
    setStatus("running", running ? "Running" : "Paused");
  }
  if (running) requestAnimationFrame(() => frame(runId));
}

// --------------------------------------------------------------------- setup

async function setup() {
  try {
    [manifest] = await Promise.all([fetchJson("scenarios.json"), init()]);
    buildInfo = await fetchJson("build-info.json").catch(() => null);
  } catch (e) {
    setStatus("failed", "Not built");
    showError(`Could not load the site's build output (run ./build.sh): ${e}`);
    return;
  }
  scenarios = manifest.scenarios;
  for (const scenario of scenarios) {
    const option = document.createElement("option");
    option.value = scenario.id;
    option.textContent = scenario.title;
    scenarioSelect.append(option);
  }
  const params = new URLSearchParams(location.search);
  if (scenarios.some((s) => s.id === params.get("scenario"))) {
    scenarioSelect.value = params.get("scenario");
  }
  showScenario();
  showTampers(params.get("tamper"));
  showEmulatorSources();
  showAnalysisSource();
  setupConsole();

  scenarioSelect.addEventListener("change", () => {
    showScenario();
    showTampers(tamperSelect.value);
    runButton.textContent = "Run";
  });
  tamperSelect.addEventListener("change", () => {
    showTamper();
    runButton.textContent = "Run";
  });
  runButton.addEventListener("click", start);
  analysisDetailsEl.addEventListener("toggle", scheduleAnalysis);
  pauseButton.addEventListener("click", togglePause);
  runButton.disabled = false;
  setStatus("idle", "Ready");
  if (params.has("run")) start();
}

setup();
