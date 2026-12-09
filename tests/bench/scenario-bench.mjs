#!/usr/bin/env node
// Licensed under the Apache-2.0 license
//
// Emulation speed benchmark for the emulator's WASM module.
//
// Loads www/pkg/openprot_wasm_bg.wasm in Node (V8, the engine Chrome uses)
// and runs scenarios of www/scenarios.json the way the page does, with no
// page around them: a batch of cycles, then the UART output, the driver's
// events and the status. A scenario runs until its driver finishes.
//
// Prints each scenario's emulated cycles, its wall time and its speed in MHz
// (million emulated cycles per second). The time to create the emulator is
// printed apart from the run.
//
// Usage:
//   node tests/bench/scenario-bench.mjs [--scenario ID]... [--runs N]
//       [--www DIR] [--pkg DIR] [--json FILE]
//
// By default: every scenario, 3 runs each. The best run is reported, since
// slower runs measure other load on the host. --pkg names the directory of
// another build of the module, to compare two builds on the same images.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opts = { scenario: [], runs: 3, www: null, pkg: null, json: null };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--scenario") opts.scenario.push(args[++i]);
  else if (a === "--runs") opts.runs = Number(args[++i]);
  else if (a === "--www") opts.www = args[++i];
  else if (a === "--pkg") opts.pkg = args[++i];
  else if (a === "--json") opts.json = args[++i];
  else {
    console.error(`unknown argument ${a}`);
    process.exit(2);
  }
}

const WWW = resolve(opts.www || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "www"));
const PKG = resolve(opts.pkg || join(WWW, "pkg"));

// Cycles per call to run().
const BATCH = 50_000;
const MAX_CYCLES = 1_000_000_000;

const manifest = JSON.parse(readFileSync(join(WWW, "scenarios.json"), "utf8"));
let scenarios = manifest.scenarios;
if (opts.scenario.length) {
  const unknown = opts.scenario.filter((id) => !scenarios.some((s) => s.id === id));
  if (unknown.length) {
    console.error(`not in ${join(WWW, "scenarios.json")}: ${unknown.join(", ")}`);
    process.exit(2);
  }
  scenarios = scenarios.filter((s) => opts.scenario.includes(s.id));
}

const mod = await import(pathToFileURL(join(PKG, "openprot_wasm.js")).href);
const wasm = readFileSync(join(PKG, "openprot_wasm_bg.wasm"));
mod.initSync({ module: wasm });

const images = new Map();
function image(info) {
  if (!images.has(info.path)) images.set(info.path, new Uint8Array(readFileSync(join(WWW, info.path))));
  return images.get(info.path);
}

function run(scenario) {
  const boot = ["caliptra_rom", "caliptra_fw", "soc_manifest", "mcu_rom", "mcu_fw"].map((name) =>
    image(scenario.images[name]),
  );
  const update = scenario.update ? [scenario.update.soc_manifest, scenario.update.mcu_fw].map(image) : [];
  const t0 = performance.now();
  const emu = new mod.Emulator(...boot, scenario.vendor_pk_hash, scenario.driver, ...update);
  const t1 = performance.now();
  let status;
  let uart = "";
  do {
    emu.run(BATCH);
    uart += emu.take_uart();
    emu.take_events();
    status = JSON.parse(emu.status());
  } while (status.state === "running" && status.cycles < MAX_CYCLES);
  const t2 = performance.now();
  emu.free();
  if (status.state !== "passed") {
    throw new Error(
      `${scenario.id}: ${status.state} after ${status.cycles} cycles: ${status.error ?? ""}\n` +
        `UART tail:\n${uart.slice(-2000)}`,
    );
  }
  return { create_s: (t1 - t0) / 1000, run_s: (t2 - t1) / 1000, cycles: status.cycles };
}

console.log(`${join(PKG, "openprot_wasm_bg.wasm")}: ${(wasm.length / 1024).toFixed(0)} KB`);
const results = [];
for (const scenario of scenarios) {
  let best = null;
  for (let i = 0; i < opts.runs; i++) {
    const r = run(scenario);
    if (!best || r.run_s < best.run_s) best = r;
  }
  const mhz = best.cycles / best.run_s / 1e6;
  results.push({ scenario: scenario.id, wasm_bytes: wasm.length, ...best, mhz });
  console.log(
    `${scenario.id.padEnd(14)} ${(best.cycles / 1e6).toFixed(2).padStart(6)}M cycles` +
      `  ${best.run_s.toFixed(2).padStart(6)} s  ${mhz.toFixed(2)} MHz` +
      `  (create ${best.create_s.toFixed(2)} s)`,
  );
}
const cycles = results.reduce((sum, r) => sum + r.cycles, 0);
const seconds = results.reduce((sum, r) => sum + r.run_s, 0);
if (results.length > 1) {
  console.log(
    `${"all".padEnd(14)} ${(cycles / 1e6).toFixed(2).padStart(6)}M cycles` +
      `  ${seconds.toFixed(2).padStart(6)} s  ${(cycles / seconds / 1e6).toFixed(2)} MHz`,
  );
}
if (opts.json) writeFileSync(opts.json, JSON.stringify(results, null, 1) + "\n");
