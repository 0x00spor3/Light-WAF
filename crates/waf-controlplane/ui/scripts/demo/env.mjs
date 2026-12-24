// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// The demo environment behind `npm run demo` and `npm run screenshots`: a real control plane with
// governance on, its own throwaway Postgres (Docker) and two fake WAF nodes that serve /metrics, each
// with a real waf-node-agent next to it: what a node says about a ruleset is what the parser says.
//
// The database is always the container started here, never WAF_CP_DATABASE_URL: this code drops it.

import { execFileSync, spawn } from "node:child_process";
import { createWriteStream, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { NODES, RULE_VERSIONS, alertsSql, buildCapture, buildEvents, toLogLines } from "./data.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(HERE, "../..");
const binary = (name) => path.resolve(UI_DIR, "../../../target/debug", process.platform === "win32" ? `${name}.exe` : name);
const CONTROL_PLANE = binary("waf-controlplane");
const NODE_AGENT = binary("waf-node-agent");

// Demo-only fixtures for a loopback service on a throwaway database.
const API_TOKEN = "demo-token";
const AUDIT_KEY = "0d".repeat(32);
export const USERS = {
  admin: { password: "demo-admin", role: "admin" },
  omar: { password: "demo-omar", role: "operator" },
  vera: { password: "demo-vera", role: "viewer" },
};

const SCRAPE_SECONDS = 5;
const AGENT_POLL_SECONDS = 3;
/** The seeded data ends here; aligned to the Overview's 5-minute buckets so its chart is reproducible. */
const ANCHOR_STEP_MS = 5 * 60 * 1000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function docker(args, input) {
  return execFileSync("docker", args, { encoding: "utf8", input, stdio: ["pipe", "pipe", "pipe"] }).trim();
}

/** Remove the demo's container; it is fine if there is none. */
function removeContainer(name) {
  try {
    docker(["rm", "-f", name]);
  } catch {
    /* no such container */
  }
}

async function assertPortFree(port) {
  await new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", () => reject(new Error(`port ${port} is in use: stop what is running there, or pass --port`)));
    probe.listen(port, "127.0.0.1", () => probe.close(resolve));
  });
}

async function waitFor(what, attempt, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await attempt()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await sleep(250);
  }
}

/** Kill a child process and wait until it is gone. */
async function kill(child) {
  if (child.exitCode !== null || child.signalCode !== null || child.pid === undefined) return;
  const exited = new Promise((resolve) => child.once("exit", resolve));
  child.kill("SIGKILL");
  await exited;
}

/** A fake WAF node: the core's /metrics text. Its rules go through a real node agent. */
class FakeNode {
  constructor(name, { allowed, perSecond, live, dir, controlPlane }) {
    this.name = name;
    this.dir = dir;
    this.controlPlane = controlPlane;
    this.allowed = allowed;
    this.perSecond = perSecond;
    this.live = live;
    this.denied = { blocked: 0, rate_limited: 0, bad_request: 0 };
    this.startedAt = Date.now();
    this.agent = null;
    this.port = 0; // picked at the first start, then kept: the control plane is configured with it
    this.server = null;
  }

  get up() {
    return this.server !== null;
  }

  /** Bring the node up: its metrics and its agent. */
  async start() {
    if (this.up) return;
    await this.listen();
    const file = path.join(this.dir, `${this.name}.toml`);
    // TOML literal string ('…'): Windows paths contain backslashes.
    writeFileSync(
      file,
      `[agent]
control_plane_url = "${this.controlPlane}"
node_name = "${this.name}"
managed_file = '${path.join(this.dir, `${this.name}.conf`)}'
reload_command = "exit 0"
poll_interval_seconds = ${AGENT_POLL_SECONDS}
`,
    );
    const log = createWriteStream(path.join(this.dir, `${this.name}-agent.log`), { flags: "a" });
    this.agent = spawn(NODE_AGENT, [file], {
      env: { ...process.env, WAF_AGENT_TOKEN: API_TOKEN },
      stdio: ["ignore", "pipe", "inherit"],
    });
    this.agent.stdout.pipe(log);
    this.agent.once("error", (e) => console.error(`${this.name}: the node agent did not start: ${e.message}`));
  }

  /** Serve the metrics only, which also picks the port. */
  async listen() {
    const server = http.createServer((req, res) => {
      if (req.url !== "/metrics") return res.writeHead(404).end();
      res.writeHead(200, { "content-type": "text/plain; version=0.0.4" }).end(this.metrics());
    });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.port, "127.0.0.1", resolve);
    });
    this.port = server.address().port;
    this.server = server;
  }

  async stop() {
    if (!this.up) return;
    const { server, agent } = this;
    this.server = null;
    this.agent = null;
    if (agent) await kill(agent);
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }

  countDenied(events) {
    this.denied = { blocked: 0, rate_limited: 0, bad_request: 0 };
    for (const { node, decision } of events) {
      if (node !== this.name) continue;
      const label = decision.message === "request blocked" ? "blocked" : decision.status === 429 ? "rate_limited" : "bad_request";
      this.denied[label] += 1;
    }
  }

  metrics() {
    const grown = this.live ? Math.floor(((Date.now() - this.startedAt) / 1000) * this.perSecond) : 0;
    const requests = { allowed: this.allowed + grown, ...this.denied, upstream_error: 14, internal_error: 0, overloaded: 0 };
    const total = Object.values(requests).reduce((sum, n) => sum + n, 0);
    // Share of requests at or under each of the core's histogram bounds (seconds).
    const cumulative = [
      ["0.0005", 0.06], ["0.001", 0.24], ["0.0025", 0.63], ["0.005", 0.84], ["0.01", 0.93], ["0.025", 0.971], ["0.05", 0.988],
      ["0.1", 0.9952], ["0.25", 0.9986], ["0.5", 0.9995], ["1", 0.9999], ["2.5", 1], ["5", 1], ["10", 1], ["+Inf", 1],
    ];
    const slower = this.name === NODES[1] ? 1.25 : 1;
    return [
      "# TYPE waf_up gauge",
      "waf_up 1",
      "# TYPE waf_requests_total counter",
      ...Object.entries(requests).map(([decision, n]) => `waf_requests_total{decision="${decision}"} ${n}`),
      "# TYPE waf_request_duration_seconds histogram",
      ...cumulative.map(([le, share]) => `waf_request_duration_seconds_bucket{le="${le}"} ${Math.floor(total * share ** slower)}`),
      `waf_request_duration_seconds_count ${total}`,
      "",
    ].join("\n");
  }
}

class Demo {
  constructor({ port, live, log }) {
    this.port = port;
    this.log = log;
    this.url = `http://127.0.0.1:${port}`;
    this.container = `waf-cp-demo-${port}`;
    this.dir = mkdtempSync(path.join(tmpdir(), "waf-cp-demo-"));
    this.logFile = path.join(this.dir, "controlplane.log");
    this.child = null;
    const common = { live, dir: this.dir, controlPlane: this.url };
    this.nodes = [
      new FakeNode(NODES[0], { allowed: 184_220, perSecond: 9, ...common }),
      new FakeNode(NODES[1], { allowed: 121_930, perSecond: 6, ...common }),
    ];
  }

  // ── Postgres ──────────────────────────────────────────────────────────────────────────────────

  async startPostgres() {
    try {
      docker(["version", "--format", "{{.Server.Version}}"]);
    } catch {
      throw new Error("the demo needs Docker for its throwaway Postgres, and `docker version` failed: is it running?");
    }
    removeContainer(this.container); // left over from a demo that was killed (the port was just checked)
    docker([
      "run", "-d", "--rm", "--name", this.container, "-e", "POSTGRES_PASSWORD=demo",
      "--tmpfs", "/var/lib/postgresql/data", "-p", "127.0.0.1::5432", "postgres:16",
    ]);
    // Over TCP: the image's init phase runs a temporary server on the Unix socket only.
    await waitFor("Postgres", () => {
      try {
        docker(["exec", this.container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"]);
        return true;
      } catch {
        return false;
      }
    });
    const pgPort = docker(["port", this.container, "5432/tcp"]).split("\n")[0].split(":").pop();
    this.databaseUrl = `postgres://postgres:demo@127.0.0.1:${pgPort}/waf_demo`;
    this.recreateDatabase();
  }

  sql(statements, database = "waf_demo") {
    return docker(["exec", "-i", this.container, "psql", "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-qAt"], statements);
  }

  recreateDatabase() {
    this.sql("DROP DATABASE IF EXISTS waf_demo WITH (FORCE);\nCREATE DATABASE waf_demo;", "postgres");
  }

  // ── Control plane ─────────────────────────────────────────────────────────────────────────────

  writeConfig() {
    const file = path.join(this.dir, "controlplane.toml");
    const nodes = this.nodes.map((n) => `[[controlplane.nodes]]\nname = "${n.name}"\nmetrics_url = "http://127.0.0.1:${n.port}/metrics"\n`);
    // TOML literal strings ('…'): Windows paths contain backslashes.
    writeFileSync(
      file,
      `[controlplane]
listen = "127.0.0.1:${this.port}"
scrape_interval_seconds = ${SCRAPE_SECONDS}
ui_dir = '${path.join(UI_DIR, "dist")}'

[controlplane.governance]
enabled = true
cookie_secure = false
bootstrap_admin = "admin"

[controlplane.alerting]
enabled = true
eval_interval_seconds = 5

[[controlplane.alerts]]
name = "block-burst-per-ip"
decision = "blocked"
group_by = "client_ip"
window_seconds = 60
threshold = 20
severity = "critical"

[[controlplane.alerts]]
name = "rejected-spike"
decision = "rejected"
window_seconds = 300
threshold = 25
severity = "warning"

[controlplane.api_inventory]
spec_path = '${path.join(HERE, "openapi.json")}'

${nodes.join("\n")}`,
    );
    return file;
  }

  async startControlPlane() {
    if (this.child) return;
    // None of the caller's WAF_CP_* settings may leak in: they could name a real database or webhook.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.toUpperCase().startsWith("WAF_CP_")));
    const child = spawn(CONTROL_PLANE, [this.writeConfig()], {
      env: {
        ...env,
        WAF_CP_DATABASE_URL: this.databaseUrl,
        WAF_CP_API_TOKEN: API_TOKEN,
        WAF_CP_AUDIT_KEY: AUDIT_KEY,
        WAF_CP_BOOTSTRAP_ADMIN_PASSWORD: USERS.admin.password,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    this.child = child;
    const logStream = createWriteStream(this.logFile, { flags: "a" });
    child.stdout.pipe(logStream, { end: false });
    child.stderr.pipe(logStream, { end: false });
    let failure = null;
    child.once("error", (e) => (failure = e.message));
    child.once("exit", (code) => {
      failure ??= `it exited with code ${code}`;
      logStream.end();
      if (this.child !== child) return; // stopped on purpose
      this.child = null;
      this.log(`the control plane stopped by itself (${failure}); log: ${this.logFile}`);
    });
    await waitFor("the control plane", async () => {
      if (failure) {
        throw new Error(`the control plane did not start: ${failure}\n${readFileSync(this.logFile, "utf8").slice(-2000)}`);
      }
      try {
        return (await fetch(`${this.url}/healthz`)).ok;
      } catch {
        return false;
      }
    });
  }

  async stopControlPlane() {
    const child = this.child;
    if (!child) return;
    this.child = null;
    await kill(child); // a crash, not a drain: open connections break
  }

  async call(method, pathname, { cookie, body, type = "application/json" } = {}) {
    const res = await fetch(`${this.url}${pathname}`, {
      method,
      headers: { "content-type": type, ...(cookie ? { cookie } : { authorization: `Bearer ${API_TOKEN}` }) },
      body: body === undefined || typeof body === "string" ? body : JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`${method} ${pathname}: ${res.status} ${await res.text()}`);
    return res;
  }

  /** Sign in and return the session cookie (`name=value`). */
  async login(username) {
    const res = await this.call("POST", "/api/login", { body: { username, password: USERS[username].password } });
    return res.headers.getSetCookie()[0].split(";")[0];
  }

  // ── Data ──────────────────────────────────────────────────────────────────────────────────────

  async seed() {
    this.anchor = Math.floor(Date.now() / ANCHOR_STEP_MS) * ANCHOR_STEP_MS;
    const events = buildEvents(this.anchor);

    const admin = await this.login("admin");
    for (const [username, { password, role }] of Object.entries(USERS)) {
      if (username !== "admin") await this.call("POST", "/api/users", { cookie: admin, body: { username, password, role } });
    }
    await this.call("POST", "/api/tokens", { cookie: admin, body: { name: "log-shipper", role: "operator" } });

    for (const node of this.nodes) {
      const lines = events.filter((e) => e.node === node.name).flatMap(toLogLines);
      await this.call("POST", `/ingest/events?node=${node.name}`, { type: "application/x-ndjson", body: `${lines.join("\n")}\n` });
    }
    await this.call("POST", `/ingest/captures?node=${NODES[0]}`, { body: buildCapture(this.anchor) });

    for (const { author, note, content, age } of RULE_VERSIONS) {
      const cookie = author === "admin" ? admin : await this.login(author);
      const { id } = await (await this.call("POST", "/api/rules/versions", { cookie, body: { content, note } })).json();
      this.sql(`UPDATE rule_versions SET created_at = '${new Date(this.anchor - age).toISOString()}' WHERE id = ${Number(id)};`);
    }
    this.sql(alertsSql(this.anchor));

    for (const node of this.nodes) {
      node.countDenied(events);
      await node.start();
    }
    await this.waitForAgents("the agents to apply the rules", (n) => n.status === "applied" && !n.silent);
    // Wait for both nodes' metrics, so the first page load already has volumes and latency.
    await waitFor("the first scrape", async () => {
      const latency = await (await this.call("GET", "/api/latency")).json();
      return latency.length === this.nodes.length;
    });
    this.seeded = true;
    return events.length;
  }

  /** A fresh install: no telemetry, no rules, no users but the bootstrap admin, no node answering. */
  async empty() {
    for (const node of this.nodes) await node.stop();
    await this.stopControlPlane();
    this.recreateDatabase();
    this.seeded = false;
    await this.startControlPlane();
  }

  // ── Nodes ─────────────────────────────────────────────────────────────────────────────────────

  node(name) {
    const node = this.nodes.find((n) => n.name === name);
    if (!node) throw new Error(`unknown node ${name}: use ${NODES.join(" or ")}`);
    return node;
  }

  /** Wait until the control plane says `ready` of the agent of every node in `names`. */
  async waitForAgents(what, ready, names = NODES) {
    await waitFor(what, async () => {
      const reported = await (await this.call("GET", "/api/rules/nodes")).json();
      return names.every((name) => reported.some((n) => n.node === name && ready(n)));
    });
  }

  async start({ seed }) {
    await this.startPostgres();
    for (const node of this.nodes) {
      await node.listen(); // picks the port the configuration needs
      await node.stop();
    }
    await this.startControlPlane();
    if (seed) await this.seed();
  }

  async stop() {
    for (const node of this.nodes) await node.stop();
    await this.stopControlPlane();
    removeContainer(this.container);
    rmSync(this.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

/**
 * Start the demo and return its controls. `live: false` freezes the node counters, so that nothing on
 * screen changes by itself.
 */
export async function startDemo({ port = 9600, seed = true, live = true, log = console.log } = {}) {
  await assertPortFree(port);
  const demo = new Demo({ port, live, log });
  try {
    await demo.start({ seed });
  } catch (e) {
    await demo.stop();
    throw e;
  }
  return demo;
}
