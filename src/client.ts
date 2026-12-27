import http from "node:http";
import { access, lstat } from "node:fs/promises";
import { parseController, assertLoopbackUrl, redactText } from "./redact.js";

export interface ClientOptions { endpoint: string; secret?: string; allowRemote?: boolean; timeout?: number; socket?: string; signal?: AbortSignal; }
export class ControllerError extends Error { constructor(readonly code: string, message: string) { super(redactText(message)); this.name = "ControllerError"; } }

/** mihomo's HTTP and IPC routes share the JSON protocol, not a Tauri IPC channel. */
export class MihomoClient {
  readonly url: URL;
  readonly unixSocket?: string;
  readonly options: ClientOptions;
  constructor(options: ClientOptions) {
    this.options = options;
    let socket: string | undefined;
    if (options.endpoint.startsWith("unix:") || /\.sock$/.test(options.endpoint) || options.socket) {
      socket = options.endpoint.replace(/^unix:/, "") || options.socket!;
      if (!socket.startsWith("/") || socket.startsWith("//") || socket.includes("\0")) throw new ControllerError("INVALID_SOCKET", "Unix socket must be an absolute filesystem path.");
      this.url = new URL("http://localhost");
      this.unixSocket = socket;
    } else this.url = parseController(options.endpoint, options.allowRemote === true);
    assertLoopbackUrl(this.url);
    if (!["http:", "https:"].includes(this.url.protocol) || this.url.username || this.url.password || options.endpoint.includes("?") || options.endpoint.includes("#")) {
      throw new ControllerError("INVALID_CONTROLLER", "Invalid loopback controller URL.");
    }
  }
  async request(method: string, endpoint: string, payload?: unknown): Promise<any> {
    if (!/^\/[a-zA-Z0-9._\/-]*(?:\?[a-zA-Z0-9._&=%+:-]*)?$/.test(endpoint) || endpoint.includes("..") || endpoint.startsWith("//")) throw new ControllerError("INVALID_ENDPOINT", "Refusing malformed controller endpoint.");
    if (this.unixSocket) {
      const stat = await lstat(this.unixSocket).catch(() => null);
      if (!stat?.isSocket() && !stat?.isSymbolicLink()) throw new ControllerError("IPC_UNAVAILABLE", "Configured Unix controller socket is absent.");
      await access(this.unixSocket).catch(() => { throw new ControllerError("IPC_UNAVAILABLE", "Configured Unix controller socket is not readable."); });
    }
    const body = payload === undefined ? undefined : JSON.stringify(payload);
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) { headers["Content-Type"] = "application/json"; headers["Content-Length"] = String(Buffer.byteLength(body)); }
    if (this.options.secret) headers.Authorization = `Bearer ${this.options.secret}`;
    return new Promise((resolve, reject) => {
      const req = http.request({
        protocol: this.url.protocol, hostname: this.url.hostname.replace(/^\[|\]$/g, ""), port: this.url.port || undefined,
        path: endpoint, method, headers, signal: this.options.signal,
        ...(this.unixSocket ? { socketPath: this.unixSocket } : {}),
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
  patch(p: string, body: unknown) { return this.request("PATCH", p, body); }
  put(p: string, body: unknown) { return this.request("PUT", p, body); }
  delete(p: string) { return this.request("DELETE", p); }
}
