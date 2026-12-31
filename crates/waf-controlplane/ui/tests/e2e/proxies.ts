// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

// Ways to break what the control plane and the browser depend on, without touching the real services
// (not a *.spec.ts, so it is not collected as a test file).

import http from "node:http";
import net from "node:net";

/** A TCP proxy in front of the test Postgres. While stopped, the database is "down": connection refused. */
export class DatabaseProxy {
  private readonly target = new URL(process.env.WAF_CP_DATABASE_URL ?? "");
  private readonly sockets = new Set<net.Socket>();
  private server: net.Server | null = null;
  private port = 0;

  get url(): string {
    const url = new URL(this.target);
    url.hostname = "127.0.0.1";
    url.port = String(this.port);
    return url.href;
  }

  async start(): Promise<void> {
    const server = net.createServer((client) => {
      const upstream = net.connect(Number(this.target.port || 5432), this.target.hostname);
      for (const [from, to] of [[client, upstream], [upstream, client]]) {
        this.sockets.add(from);
        from.on("error", () => {});
        from.on("close", () => {
          this.sockets.delete(from);
          to.destroy();
        });
        from.pipe(to);
      }
    });
    await new Promise<void>((resolve) => server.listen(this.port, "127.0.0.1", resolve));
    this.port = (server.address() as net.AddressInfo).port;
    this.server = server;
  }

  async stop(): Promise<void> {
    const { server } = this;
    this.server = null;
    if (!server) return;
    const closed = new Promise((resolve) => server.close(resolve));
    for (const socket of this.sockets) socket.destroy();
    await closed;
  }
}

/** An HTTP proxy that can accept requests without ever answering them. Unlike a held `page.route`, these
 * occupy the browser's connections, of which it opens six per host. */
export class HangingProxy {
  /** Requests whose path matches are never answered. */
  hang: RegExp | null = null;
  private readonly server: http.Server;

  constructor(target: string) {
    const { hostname, port } = new URL(target);
    this.server = http.createServer((req, res) => {
      if (this.hang?.test(req.url ?? "")) return;
      // Only the path comes from the request: an absolute URL in it must not choose another host.
      const upstream = http.request({ hostname, port, path: req.url, method: req.method, headers: req.headers }, (answer) => {
        res.writeHead(answer.statusCode ?? 502, answer.headers);
        answer.pipe(res);
      });
      upstream.on("error", () => res.destroy());
      req.pipe(upstream);
    });
  }

  async start(port: number): Promise<void> {
    await new Promise<void>((resolve) => this.server.listen(port, "127.0.0.1", resolve));
  }

  async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise((resolve) => this.server.close(resolve));
  }
}
