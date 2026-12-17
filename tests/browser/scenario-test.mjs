#!/usr/bin/env node
// Licensed under the Apache-2.0 license
//
// Runs the scenarios on the page in a real (headless) browser.
//
// Serves www/ on a local port, launches headless Firefox, drives it over
// WebDriver BiDi (see harness.mjs), and for each scenario in
// www/scenarios.json selects it and clicks Run, as a user would. The page
// must report that the scenario passed. It then tampers with the images of the
// scenarios in TAMPERING, and the page must report who noticed. It sends the
// requests in REQUESTS from the page after the scenarios that they are for.
//
// Usage:
//   node tests/browser/scenario-test.mjs [--scenario ID]... [--timeout SECS] [--out DIR]
//
// With --out, each run's UART output, final page state and a full-page
// screenshot are written to DIR/<id>-uart.txt, DIR/<id>-state.json and
// DIR/<id>.png.
//
// See harness.mjs for the environment variables that pick the browser.
// Requires Node 22+ (global WebSocket).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { WWW, sleep, tail, withBrowser } from "./harness.mjs";

function parseArgs(argv) {
  const out = { scenarios: [], timeout: 600, outDir: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--scenario") out.scenarios.push(argv[++i]);
    else if (argv[i] === "--timeout") out.timeout = Number(argv[++i]);
    else if (argv[i] === "--out") out.outDir = argv[++i];
    else if (argv[i] === "-h" || argv[i] === "--help") {
      console.log("usage: scenario-test.mjs [--scenario ID]... [--timeout SECS] [--out DIR]");
      process.exit(0);
    } else throw new Error(`unknown argument: ${argv[i]}`);
  }
  return out;
}

const PAGE_STATE = `({
  state: document.getElementById("status").dataset.state,
  status: document.getElementById("status").textContent,
  stats: document.getElementById("stats").textContent,
  error: document.getElementById("error").hidden ? "" : document.getElementById("error").textContent,
  runDisabled: document.getElementById("run").disabled,
  selected: document.getElementById("scenario").value,
  verdicts: [...document.querySelectorAll("#steps .appraisal tbody tr")].map((row) => row.dataset.verdict),
  steps: [...document.querySelectorAll("#steps .step")].map((step) => ({
    name: step.querySelector(".step-name").textContent,
    state: step.dataset.state,
    messages: [...step.querySelectorAll(".message-head")].map((m) => m.textContent),
  })),
  certificates: [...document.querySelectorAll("#steps .certificate")].map((card) => ({
    title: card.querySelector(".cert-title").textContent,
    subject: card.querySelector(".cert-cn")?.textContent ?? "",
    signature: card.querySelector(".cert-check").textContent,
    extensions: card.querySelectorAll(".cert-ext").length,
    pem: card.querySelector("a[download]").href,
  })),
  analysis: {
    shown: !document.getElementById("analysis").hidden,
    stages: [...document.querySelectorAll("#analysis-body h2")].filter((h) => h.textContent.startsWith("Stage")).length,
    graphs: document.querySelectorAll("#analysis-body svg").length,
    text: document.getElementById("analysis-body").textContent,
  },
  uart: document.getElementById("uart").textContent,
  console: {
    shown: !document.getElementById("console").hidden,
    busy: document.getElementById("console-send").disabled,
    error: document.getElementById("console-error").textContent,
    request: document.getElementById("console-request").textContent,
    response: document.getElementById("console-response").textContent,
  },
  images: document.getElementById("images").tBodies[0].innerText,
  coloredSpans: document.querySelectorAll('#uart span[class*="ansi-fg-"]').length,
  frames: window.frameCount ?? 0,
})`;

// Counts the page's animation frames in window.frameCount.
const COUNT_FRAMES = `(window.frameCount = 0, requestAnimationFrame(function count() {
  window.frameCount++;
  requestAnimationFrame(count);
}), true)`;

// The certificates that a scenario's driver reports, by scenario id.
const CERTIFICATES = {
  spdm: ["LDevID certificate", "FMC alias certificate", "Runtime alias certificate", "Leaf certificate"],
};

// How many measurements the driver compares with an expected value, by
// scenario id.
const COMPARED = { spdm: 7 };

// What to tamper with in a scenario, and a part of the error that the page
// must then show.
const TAMPERING = {
  spdm: {
    "caliptra-fw": "IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH",
    "soc-manifest": "RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID",
    "mcu-fw": "IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH",
    reference: "does not run the expected firmware. No match for: MCU firmware",
  },
  pldm: {
    "update-soc-manifest": "verify result",
    "update-mcu-fw": "verify result",
  },
};

// Requests to choose on the page after a scenario, and a part of what the last
// step and the response in the form must then show. The third entry, if there
// is one, is a part of the decoded response.
const REQUESTS = {
  runtime: [
    ["Get Message Type Support", "← MCTP control Get Message Type Support", "Number of message types"],
    ["GET_DIGESTS", "UnexpectedRequest", "Error code"],
    ["GET_VERSION", "← SPDM VERSION", "1.2.0"],
    ["GET_CAPABILITIES", "← SPDM CAPABILITIES", "CERT_CAP, CHAL_CAP, MEAS_CAP (signature)"],
    ["NEGOTIATE_ALGORITHMS", "← SPDM ALGORITHMS", "ECDSA P-384"],
    ["GET_DIGESTS", "← SPDM DIGESTS", "Digest of slot 0"],
    ["GET_CERTIFICATE, the first 512 bytes", "← SPDM CERTIFICATE", "Portion of the chain"],
    ["CHALLENGE", "← SPDM CHALLENGE_AUTH", "Signature"],
    ["GET_MEASUREMENTS", "CHUNK_GET with handle 0x01"],
    ["CHUNK_GET, the first chunk of handle 1", "← SPDM CHUNK_RESPONSE", "Size of the whole response"],
    ["PLDM GetTID (no service answers)", "No response"],
    ["Set Endpoint ID to 10", "endpoint ID 10"],
    ["Get Endpoint ID", "← MCTP control Get Endpoint ID", "another one is in use"],
  ],
  spdm: [["GET_VERSION", "← SPDM VERSION"]],
};

// Sends the requests in REQUESTS for scenario `id` from the page.
async function sendRequests(bidi, context, id) {
  const send = `document.getElementById("console-send").click()`;
  const state = () => bidi.eval(context, PAGE_STATE);
  for (const [name, expected, decoded = ""] of REQUESTS[id]) {
    await bidi.eval(
      context,
      `(() => {
        const select = document.getElementById("console-preset");
        select.selectedIndex = [...select.options].findIndex((o) => o.text === ${JSON.stringify(name)});
        select.dispatchEvent(new Event("change"));
        ${send};
        return true;
      })()`,
    );
    const by = Date.now() + 60_000;
    while ((await state()).console.busy) {
      if (Date.now() > by) throw new Error(`${id}: ${name}: no answer after 60 s`);
      await sleep(100);
    }
    const last = await bidi.eval(
      context,
      `(({ dataset, textContent }) => ({ state: dataset.state, text: textContent }))(document.querySelector("#steps").lastElementChild)`,
    );
    if (last.state !== "done" || !last.text.includes(expected)) {
      throw new Error(`${id}: ${name}: the last step is [${last.state}] ${last.text}`);
    }
    const { request, response } = (await state()).console;
    if (!response.includes(expected) || !response.includes(decoded)) {
      throw new Error(`${id}: ${name}: the form shows the response ${response}`);
    }
    if (!request || request.includes("ends here")) throw new Error(`${id}: ${name}: decoded as ${request}`);
  }
  const steps = (await state()).steps.length;
  await bidi.eval(context, `(document.getElementById("console-bytes").value = "80 0", ${send}, true)`);
  const st = await state();
  if (!st.console.error || st.console.busy || st.steps.length !== steps) {
    throw new Error(`${id}: a request with an odd number of digits was sent`);
  }
  console.log(`  console: ${REQUESTS[id].length} request(s)`);
}

// Why the certificate cards of the page are not the ones `id` should show,
// or "" if they are.
function certificateProblem(id, cards) {
  const titles = cards.map((card) => card.title);
  const expected = CERTIFICATES[id] ?? [];
  if (titles.join() !== expected.join()) return `certificates shown: [${titles.join(", ")}]`;
  for (const [i, card] of cards.entries()) {
    if (!card.subject) return `${card.title}: no subject`;
    if (card.extensions === 0) return `${card.title}: no extensions`;
    // Each certificate after the first is checked against the one before.
    if (i > 0 && !card.signature.startsWith("Verifies")) return `${card.title}: ${card.signature}`;
    const pem = Buffer.from(card.pem.split(",")[1], "base64").toString();
    if (!/^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n$/.test(pem)) {
      return `${card.title}: the download is not a PEM certificate`;
    }
  }
  return "";
}

async function runScenario(bidi, context, baseUrl, pageErrors, scenario, args) {
  const id = scenario.id;
  console.log(`\n=== ${id}: ${scenario.title} ===`);
  pageErrors.length = 0;
  await bidi.send("browsingContext.navigate", {
    context,
    url: `${baseUrl}?scenario=${encodeURIComponent(id)}`,
    wait: "complete",
  });

  // Wait for the WASM module and scenarios.json.
  let st;
  const readyBy = Date.now() + 60_000;
  for (;;) {
    st = await bidi.eval(context, PAGE_STATE);
    if (!st.runDisabled) break;
    if (st.state === "failed" || Date.now() > readyBy) {
      throw new Error(`${id}: the page did not become ready: ${st.status} ${st.error}`);
    }
    await sleep(250);
  }
  if (st.selected !== id) throw new Error(`${id}: the page selected ${st.selected}`);

  await bidi.eval(context, `(document.getElementById("run").click(), true)`);
  await bidi.eval(context, COUNT_FRAMES);

  const save = async () => {
    if (!args.outDir) return;
    mkdirSync(args.outDir, { recursive: true });
    const { uart, ...rest } = st;
    writeFileSync(join(args.outDir, `${id}-uart.txt`), uart);
    writeFileSync(join(args.outDir, `${id}-state.json`), JSON.stringify({ ...rest, pageErrors }, null, 2));
    try {
      const shot = await bidi.send("browsingContext.captureScreenshot", { context, origin: "document" });
      writeFileSync(join(args.outDir, `${id}.png`), Buffer.from(shot.data, "base64"));
    } catch (e) {
      console.warn(`screenshot failed: ${e.message}`);
    }
  };
  const fail = async (why) => {
    await save();
    throw new Error(
      `${id}: ${why}\nstatus: ${st.status}\nstats: ${st.stats}\n` +
        `steps:\n${st.steps.map((s) => `  [${s.state}] ${s.name}`).join("\n")}\n` +
        (pageErrors.length ? `page errors:\n${pageErrors.join("\n")}\n` : "") +
        `UART tail:\n${tail(st.uart)}`,
    );
  };

  const started = Date.now();
  let shown = 0;
  // Until the page reports the result: the time, and the page's animation
  // frames per second.
  let seconds = 0;
  let framesPerSecond = 0;
  for (;;) {
    await sleep(1000);
    st = await bidi.eval(context, PAGE_STATE);
    seconds = (Date.now() - started) / 1000;
    framesPerSecond = st.frames / seconds;
    for (const step of st.steps.slice(shown)) console.log(`  step: ${step.name}`);
    shown = st.steps.length;
    if (st.state === "passed") break;
    if (st.state === "failed") await fail(`the scenario failed: ${st.error}`);
    if (pageErrors.length) await fail("the page logged an error");
    if (Date.now() - started > args.timeout * 1000) await fail(`not finished after ${args.timeout} s`);
  }

  if (st.steps.length === 0) await fail("passed without reporting a step");
  const notPassed = st.steps.filter((s) => s.state !== "passed");
  if (notPassed.length) await fail(`steps not marked passed: ${notPassed.map((s) => s.name).join(", ")}`);
  if (!st.uart.trim()) await fail("no UART output");
  if (!st.images.includes(scenario.image)) await fail("the image's label is not listed");
  // OpenPRoT's log lines color the level; the escape sequences must be
  // rendered, not printed.
  if (st.coloredSpans === 0) await fail("no colored text in the UART pane");
  if (/\x1b|\[\d+(;\d+)*m/.test(st.uart)) await fail("an escape sequence was printed in the UART pane");
  const matches = st.verdicts.filter((verdict) => verdict === "match").length;
  const failures = st.verdicts.filter((verdict) => !["match", "no_reference"].includes(verdict)).length;
  if (failures || matches !== (COMPARED[id] ?? 0)) await fail(`measurements compared: [${st.verdicts.join(", ")}]`);
  const problem = certificateProblem(id, st.certificates);
  if (problem) await fail(problem);

  // A scenario with certificates offers the analysis of their chain, closed.
  // Opened, it has a stage for each certificate.
  const stages = (CERTIFICATES[id] ?? []).length;
  if (st.analysis.shown !== stages > 0) await fail(`certificate chain analysis shown: ${st.analysis.shown}`);
  if (stages > 0) {
    if (st.analysis.text) await fail("the certificate chain analysis ran before it was opened");
    await bidi.eval(context, `(document.querySelector("#analysis-details > summary").click(), true)`);
    const analysisBy = Date.now() + 60_000;
    for (;;) {
      await sleep(500);
      st = await bidi.eval(context, PAGE_STATE);
      if (st.analysis.text.includes(`Stage ${stages - 1}:`)) break;
      if (Date.now() > analysisBy) await fail(`certificate chain analysis: ${st.analysis.text.slice(0, 200)}`);
    }
    // The graph is drawn after the text, if Mermaid loads.
    for (let i = 0; i < 30 && st.analysis.graphs === 0; i++) {
      await sleep(500);
      st = await bidi.eval(context, PAGE_STATE);
    }
    // Without marked or Mermaid the page shows the analysis as text. Firefox
    // logs a module that did not load as an error.
    for (let i = pageErrors.length - 1; i >= 0; i--) {
      if (pageErrors[i].includes("//cdn.jsdelivr.")) console.log(`  not loaded: ${pageErrors.splice(i, 1)[0]}`);
    }
    console.log(`  analysis: ${st.analysis.stages} stages, ${st.analysis.graphs} graph(s)`);
  }
  if (st.console.shown !== id in REQUESTS) await fail(`console shown: ${st.console.shown}`);
  if (id in REQUESTS) await sendRequests(bidi, context, id);
  if (pageErrors.length) await fail("the page logged an error");
  await save();
  console.log(
    `PASS ${id}: ${st.steps.length} steps in ${seconds.toFixed(0)} s` +
      ` (${st.stats}, ${framesPerSecond.toFixed(0)} frames/s)`,
  );
}

// Runs `scenario` with `tamper` changed, which the page takes from its URL.
// The page must show an error that contains `reason`.
async function runTampered(bidi, context, baseUrl, pageErrors, scenario, tamper, reason, args) {
  const name = `${scenario.id} with ${tamper} changed`;
  pageErrors.length = 0;
  const url = `${baseUrl}?scenario=${scenario.id}&tamper=${tamper}&run`;
  await bidi.send("browsingContext.navigate", { context, url, wait: "complete" });
  const by = Date.now() + args.timeout * 1000;
  let st;
  do {
    await sleep(500);
    st = await bidi.eval(context, PAGE_STATE);
    if (pageErrors.length) throw new Error(`${name}: page errors:\n${pageErrors.join("\n")}`);
    if (Date.now() > by) throw new Error(`${name}: not finished after ${args.timeout} s`);
  } while (st.state !== "passed" && st.state !== "failed");
  if (st.state === "passed") throw new Error(`${name}: the scenario passed`);
  if (!st.error.includes(reason)) throw new Error(`${name}: unexpected error: ${st.error}`);
  const mismatches = st.verdicts.filter((verdict) => verdict === "mismatch").length;
  if (mismatches !== (tamper === "reference" ? 1 : 0)) throw new Error(`${name}: ${mismatches} mismatches shown`);
  if (args.outDir) {
    const shot = await bidi.send("browsingContext.captureScreenshot", { context, origin: "document" });
    writeFileSync(join(args.outDir, `${scenario.id}-${tamper}.png`), Buffer.from(shot.data, "base64"));
  }
  console.log(`PASS ${name}: ${st.error}`);
}

const args = parseArgs(process.argv.slice(2));
const manifest = JSON.parse(readFileSync(join(WWW, "scenarios.json"), "utf8"));
let scenarios = manifest.scenarios;
if (args.scenarios.length) {
  const unknown = args.scenarios.filter((id) => !scenarios.some((s) => s.id === id));
  if (unknown.length) throw new Error(`not in www/scenarios.json: ${unknown.join(", ")}`);
  scenarios = scenarios.filter((s) => args.scenarios.includes(s.id));
}

await withBrowser(async (bidi, context, baseUrl, pageErrors) => {
  for (const scenario of scenarios) {
    await runScenario(bidi, context, baseUrl, pageErrors, scenario, args);
    for (const [tamper, reason] of Object.entries(TAMPERING[scenario.id] ?? {})) {
      await runTampered(bidi, context, baseUrl, pageErrors, scenario, tamper, reason, args);
    }
  }
});
console.log(`\n${scenarios.length} scenario(s) passed`);
