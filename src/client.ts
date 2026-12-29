import http from "node:http";
import { access, lstat } from "node:fs/promises";
import { parseController, assertLoopbackUrl, isLoopback, isPrivateLanHost, redactText } from "./redact.js";

export interface ClientOptions { endpoint: string; secret?: string; allowRemote?: boolean; allowLanReadOnly?: boolean; timeout?: number; socket?: string; signal?: AbortSignal; }
export class ControllerError extends Error { constructor(readonly code: string, message: string) { super(redactText(message)); this.name = "ControllerError"; } }

const WIN_PIPE_RE = /^\\\\\.\\pipe\\[A-Za-z0-9._-]+(?:\\[A-Za-z0-9._-]+)?$/;

/** mihomo's HTTP and IPC routes share the JSON protocol, not a Tauri IPC channel. */
export class MihomoClient {
  readonly url: URL;
  readonly unixSocket?: string;
  readonly namedPipe?: string;
  readonly isLanGateway: boolean;
  readonly options: ClientOptions;
  constructor(options: ClientOptions) {
    this.options = options;
    const allowLan = options.allowLanReadOnly === true;
    const raw = (options.endpoint || "").trim();
    if (raw.startsWith("pipe:") || raw.startsWith("\\\\.\\pipe\\") || (options.socket && options.socket.startsWith("\\\\.\\pipe\\"))) {
      const pipe = raw.startsWith("pipe:") ? raw.slice("pipe:".length) : (raw.startsWith("\\\\.\\pipe\\") ? raw : options.socket!);
      if (!WIN_PIPE_RE.test(pipe) || pipe.includes("..") || pipe.includes("\0")) {
        throw new ControllerError("INVALID_PIPE", "Windows named pipe must match \\\\.\\pipe\\<name> without traversal characters.");
      }
      this.url = new URL("http://localhost");
      this.namedPipe = pipe;
    } else if (raw.startsWith("unix:") || /\.sock$/.test(raw) || options.socket) {
      const socket = raw.replace(/^unix:/, "") || options.socket!;
      if (!socket.startsWith("/") || socket.startsWith("//") || socket.includes("\0")) throw new ControllerError("INVALID_SOCKET", "Unix socket must be an absolute filesystem path.");
      this.url = new URL("http://localhost");
      this.unixSocket = socket;
    } else {
      this.url = parseController(raw, options.allowRemote === true, allowLan);
    }
    assertLoopbackUrl(this.url, allowLan);
    if (!["http:", "https:"].includes(this.url.protocol) || this.url.username || this.url.password || raw.includes("?") || raw.includes("#")) {
      throw new ControllerError("INVALID_CONTROLLER", "Invalid loopback controller URL.");
    }
    this.isLanGateway = !this.namedPipe && !this.unixSocket && !isLoopback(this.url.hostname) && isPrivateLanHost(this.url.hostname);
    if (this.isLanGateway && (!options.secret || !options.secret.trim())) {
      throw new ControllerError("LAN_SECRET_REQUIRED", "LAN gateway inspection (CLASH_VERGE_ALLOW_LAN_READONLY=1) requires a non-empty Bearer secret (CLASH_VERGE_SECRET).");
    }
  }
  async request(method: string, endpoint: string, payload?: unknown): Promise<any> {
    if (this.isLanGateway && method.toUpperCase() !== "GET") {
      throw new ControllerError("LAN_READONLY_ENFORCED", "LAN gateway mode (CLASH_VERGE_ALLOW_LAN_READONLY=1) is strictly read-only; mutating controller calls are blocked.");
    }
    if (!/^\/[a-zA-Z0-9._\/%~!$'()*+,;=:@-]*(?:\?[a-zA-Z0-9._&=%+:~!$'()*+,;=@-]*)?$/.test(endpoint) || endpoint.includes("..") || endpoint.startsWith("//")) throw new ControllerError("INVALID_ENDPOINT", "Refusing malformed controller endpoint.");
    if (this.unixSocket) {
      const stat = await lstat(this.unixSocket).catch(() => null);
      if (!stat?.isSocket() && !stat?.isSymbolicLink()) throw new ControllerError("IPC_UNAVAILABLE", "Configured Unix controller socket is absent.");
      await access(this.unixSocket).catch(() => { throw new ControllerError("IPC_UNAVAILABLE", "Configured Unix controller socket is not readable."); });
    }
    const body = payload === undefined ? undefined : JSON.stringify(payload);
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) { headers["Content-Type"] = "application/json"; headers["Content-Length"] = String(Buffer.byteLength(body)); }
    if (this.options.secret) headers.Authorization = `Bearer ${this.options.secret}`;
    const ipcPath = this.namedPipe || this.unixSocket;
    return new Promise((resolve, reject) => {
      const req = http.request({
        protocol: this.url.protocol, hostname: this.url.hostname.replace(/^\[|\]$/g, ""), port: this.url.port || undefined,
        path: endpoint, method, headers, signal: this.options.signal,
        ...(ipcPath ? { socketPath: ipcPath } : {}),
        ...(this.url.protocol === "https:" ? { rejectUnauthorized: true } : {}),
      }, (res) => {
        const chunks: Buffer[] = []; let bytes = 0;
        res.on("data", (chunk: Buffer) => { bytes += chunk.length; if (bytes <= 2 * 1024 * 1024) chunks.push(chunk); });
        res.on("end", () => {
          if (bytes > 2 * 1024 * 1024) return reject(new ControllerError("RESPONSE_LIMIT", "Controller response exceeds 2 MiB. Narrow your query."));
          const status = res.statusCode ?? 0, raw = Buffer.concat(chunks).toString("utf8");
          if (status < 200 || status >= 300) return reject(new ControllerError(`CONTROLLER_${status}`, status === 401 || status === 403 ? "Controller rejected authentication. Verify the local secret; it is never returned." : status === 404 ? "Controller route/object not found." : `Controller returned HTTP ${status}.`));
          if (!raw.trim() || status === 204) return resolve(null);
          try { resolve(JSON.parse(raw)); } catch { reject(new ControllerError("INVALID_RESPONSE", "Controller did not return the expected JSON object.")); }
        });
      });
      req.setTimeout(this.options.timeout || 5000, () => req.destroy(new ControllerError("TIMEOUT", "Controller request timed out.")));
      req.on("error", (e) => reject(e instanceof ControllerError ? e : new ControllerError("UNAVAILABLE", e.name === "AbortError" ? "Request deadline reached." : "Local controller unavailable.")));
      if (body) req.write(body);
      req.end();
    });
  }
  get(p: string) { return this.request("GET", p); }
  post(p: string, body?: unknown) { return this.request("POST", p, body); }
  patch(p: string, body: unknown) { return this.request("PATCH", p, body); }
  put(p: string, body: unknown) { return this.request("PUT", p, body); }
  delete(p: string) { return this.request("DELETE", p); }

  /**
   * Bounded newline-delimited JSON stream sampler for mihomo `/traffic`, `/memory`, and `/logs`.
   * Cuts the stream cleanly after `durationMs` or `maxEvents` and redacts every raw text frame.
   */
  async sampleStream(endpoint: string, durationMs = 1500, maxEvents = 50): Promise<any[]> {
    if (!/^\/(?:traffic|memory|logs)(?:\?[a-zA-Z0-9._&=%+:~-]*)?$/.test(endpoint)) {
      throw new ControllerError("INVALID_STREAM", "Stream sampling is restricted to /traffic, /memory, and /logs.");
    }
    if (this.unixSocket) {
      const stat = await lstat(this.unixSocket).catch(() => null);
      if (!stat?.isSocket() && !stat?.isSymbolicLink()) throw new ControllerError("IPC_UNAVAILABLE", "Configured Unix controller socket is absent.");
      await access(this.unixSocket).catch(() => { throw new ControllerError("IPC_UNAVAILABLE", "Configured Unix controller socket is not readable."); });
    }
    const clampedMs = Math.max(200, Math.min(8000, Math.trunc(durationMs)));
    const clampedMax = Math.max(1, Math.min(200, Math.trunc(maxEvents)));
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.options.secret) headers.Authorization = `Bearer ${this.options.secret}`;
    const ipcPath = this.namedPipe || this.unixSocket;

    return new Promise((resolve, reject) => {
      let finished = false;
      const events: any[] = [];
      let carry = "";
      let timer: ReturnType<typeof setTimeout> | null = null;
      const done = (err?: Error) => {
        if (finished) return;
        finished = true;
        if (timer) clearTimeout(timer);
        if (err && events.length === 0) reject(err);
        else resolve(events);
      };

      const req = http.request({
        protocol: this.url.protocol,
        hostname: this.url.hostname.replace(/^\[|\]$/g, ""),
        port: this.url.port || undefined,
        path: endpoint,
        method: "GET",
        headers,
        signal: this.options.signal,
        ...(ipcPath ? { socketPath: ipcPath } : {}),
        ...(this.url.protocol === "https:" ? { rejectUnauthorized: true } : {}),
      }, (res) => {
        const status = res.statusCode ?? 0;
        if (status < 200 || status >= 300) {
          res.destroy();
          return done(new ControllerError(`CONTROLLER_${status}`, status === 401 || status === 403 ? "Controller rejected authentication." : `Controller stream returned HTTP ${status}.`));
        }
        timer = setTimeout(() => {
          res.destroy();
          req.destroy();
          done();
        }, clampedMs);
        res.on("data", (chunk: Buffer) => {
          carry += chunk.toString("utf8");
          let nl: number;
          while ((nl = carry.indexOf("\n")) >= 0) {
            const line = carry.slice(0, nl).trim();
            carry = carry.slice(nl + 1);
            if (!line) continue;
            try {
              events.push(JSON.parse(line));
            } catch {
              events.push({ raw: redactText(line, 400) });
            }
            if (events.length >= clampedMax) {
              res.destroy();
              req.destroy();
              return done();
            }
          }
        });
        res.on("end", () => done());
        res.on("error", () => done());
      });
      req.setTimeout(clampedMs + 3000, () => {
        req.destroy();
        done();
      });
      req.on("error", (e) => done(e instanceof ControllerError ? e : new ControllerError("UNAVAILABLE", "Local controller stream unavailable.")));
      req.end();
    });
  }
}
