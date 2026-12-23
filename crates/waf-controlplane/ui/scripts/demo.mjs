// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// `npm run demo`: a local control plane with realistic data, and commands to break it while you watch.
// See crates/waf-controlplane/README.md, "Demo environment". Everything is discarded on exit.

import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import { NODES } from "./demo/data.mjs";
import { USERS, startDemo } from "./demo/env.mjs";

const HELP = `Commands
  node down [name]   stop a node: it no longer answers /metrics (default ${NODES[1]})
  node up [name]     bring it back
  cp down            kill the control plane; pages already open stay open
  cp up              start it again, same data and sessions
  empty              empty database, as on a fresh install (sign in again as admin)
  seed               start over with the demo data (sign in again)
  help               this list
  quit               stop everything and discard the data`;

const { values: opts } = parseArgs({
  options: {
    port: { type: "string", default: "9600" },
    empty: { type: "boolean", default: false },
    "node-down": { type: "boolean", default: false },
  },
});

console.log("Starting the demo (Postgres in Docker, control plane, two nodes)…");
const demo = await startDemo({ port: Number(opts.port), seed: !opts.empty }).catch((e) => {
  console.error(`demo: ${e.message}`);
  process.exit(1);
});
if (opts["node-down"]) await demo.node(NODES[1]).stop();

console.log(`\nDashboard: ${demo.url}`);
for (const [name, { role }] of Object.entries(USERS)) {
  if (demo.seeded || name === "admin") console.log(`  ${role.padEnd(9)} ${name}`);
}
console.log('Passwords: crates/waf-controlplane/README.md, "Demo environment".');
console.log(`\nFor hot reload, run \`npm run dev\` next to it (it proxies the API to port 9600).\n\n${HELP}\n`);

const COMMANDS = {
  async node([state, name = NODES[1]]) {
    const node = demo.node(name);
    if (state === "down") await node.stop();
    else if (state === "up") await node.start();
    else throw new Error("use `node down [name]` or `node up [name]`");
    return `${name} is ${state}`;
  },
  async cp([state]) {
    if (state === "down") await demo.stopControlPlane();
    else if (state === "up") await demo.startControlPlane();
    else throw new Error("use `cp down` or `cp up`");
    return `the control plane is ${state}`;
  },
  async empty() {
    await demo.empty();
    return "the database is empty";
  },
  async seed() {
    await demo.empty();
    return `${await demo.seed()} events seeded`;
  },
  async help() {
    return HELP;
  },
};

let stopping = false;
async function quit() {
  if (stopping) return;
  stopping = true;
  console.log("Stopping the demo…");
  await demo.stop();
  process.exit(0);
}
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, quit);

const input = createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY });
input.on("SIGINT", quit);
input.setPrompt("demo> ");
input.prompt();
// `for await`: one command finishes before the next one starts.
for await (const line of input) {
  const [command, ...args] = line.trim().split(/\s+/);
  if (command === "quit" || command === "exit") await quit();
  if (command) {
    try {
      if (!Object.hasOwn(COMMANDS, command)) throw new Error(`unknown command: ${command} (try \`help\`)`);
      console.log(await COMMANDS[command](args));
    } catch (e) {
      console.log(e.message);
    }
  }
  input.prompt();
}
// Input closed (not a terminal): keep running until a signal.
