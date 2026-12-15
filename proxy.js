// DeepSeek Harness on a loopback port, behind password authentication.
// Basic Auth guards the public listener and every HTTP/WebSocket request.
// The dsh browser session is established internally after Basic Auth succeeds;
// its launch token is never logged or sent to the browser.
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 10000);
const PASSWORD = process.env.ACCESS_PASSWORD || "";
// Render injects RENDER_EXTERNAL_URL for the service's real hostname, which may
// carry a generated suffix (for example -xyfn). Prefer it so the dsh trust fence
// and public URL always match the authority the browser actually uses.
const PUBLIC_URL = (
  process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL || "https://my-free-server-1-xyfn.onrender.com"
).replace(/\/+$/, "");
const TRUSTED_HOST = process.env.TRUSTED_HOST || new URL(PUBLIC_URL).host;
const DSH_PORT = Number(process.env.DSH_PORT || 3080);
const DSH_BIN = process.env.DSH_BIN || path.join(HERE, "node_modules", "@deepseek-ai", "dsh", "lib", "bin.js");
const log = (...args) => console.log(new Date().toISOString(), "[proxy]", ...args);

if (!PASSWORD) {
  console.error("FATAL: ACCESS_PASSWORD is required. Set it in Render > Environment.");
  process.exit(1);
}

function digest(value) {
  return createHash("sha256").update(value).digest();
}

function authorized(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Basic ")) return false;
  try {
    const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
    const separator = decoded.indexOf(":");
    if (separator < 0) return false;
    const userOK = timingSafeEqual(digest(decoded.slice(0, separator)), digest("admin"));
    const passwordOK = timingSafeEqual(digest(decoded.slice(separator + 1)), digest(PASSWORD));
    return userOK && passwordOK;
  } catch {
    return false;
  }
}

function challenge(res) {
  res.writeHead(401, {
    "www-authenticate": 'Basic realm="DSH", charset="UTF-8"',
    "cache-control": "no-store",
    "content-type": "text/plain; charset=utf-8",
  });
  res.end("Authentication required");
}

const args = [
  DSH_BIN, "--profile", "web", "--port", String(DSH_PORT),
  "--host", "127.0.0.1", "--trusted-host", TRUSTED_HOST,
  "--public-url", PUBLIC_URL, "--no-open",
];
const child = spawn(process.execPath, args, {
  env: {
    ...process.env,
    DSH_HOME: process.env.DSH_HOME || "/opt/render/.dsh",
    // Free tier is 512 MB total. Cap dsh's own V8 heap so the pair of Node
    // processes cannot push the container over the limit and get OOM-killed.
    NODE_OPTIONS: "--max-old-space-size=256",
  },
  stdio: ["ignore", "pipe", "pipe"],
});
let launchToken;
let sessionCookie;
let sessionExpiresAt = 0;
let sessionPromise;
let ready = false;
let exiting = false;

function redact(value) {
  return String(value).replace(/token=[A-Za-z0-9_-]+/g, "token=<redacted>");
}

function onDshLine(line) {
  const match = line.match(/token=([A-Za-z0-9_-]+)/);
  if (match) {
    launchToken = match[1];
    sessionCookie = undefined;
    sessionExpiresAt = 0;
    ready = true;
    log("dsh is ready; browser session can be established");
    return;
  }
  log("dsh:", redact(line));
}

let stdoutBuffer = "";
child.stdout.on("data", (chunk) => {
  stdoutBuffer += chunk;
  let index;
  while ((index = stdoutBuffer.indexOf("\n")) >= 0) {
    const line = stdoutBuffer.slice(0, index).trim();
    stdoutBuffer = stdoutBuffer.slice(index + 1);
    if (line) onDshLine(line);
  }
});
child.stderr.on("data", (chunk) => process.stdout.write(redact(chunk)));
child.on("error", (error) => {
  console.error("FATAL: could not start dsh:", error.message);
  process.exit(1);
});
child.on("exit", (code, signal) => {
  console.error(`dsh exited (code=${code}, signal=${signal}); proxy exiting for Render to restart.`);
  process.exit(exiting ? 0 : (code || 1));
});

function shutdown(signal) {
  exiting = true;
  log(`received ${signal}; stopping dsh`);
  child.kill("SIGTERM");
  setTimeout(() => child.kill("SIGKILL"), 8000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

// Host and Origin must remain the public authority. dsh's /api fence compares
// them; rewriting either one makes otherwise authenticated requests fail.
const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
]);
function upstreamHeaders(req) {
  const headers = {};
  for (const [name, value] of Object.entries(req.headers)) {
    if (!HOP_HEADERS.has(name.toLowerCase()) && name.toLowerCase() !== "authorization") {
      headers[name] = value;
    }
  }
  return headers;
}

function requestDsh(options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: DSH_PORT, ...options }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ res, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.setTimeout(15000, () => req.destroy(new Error("dsh session exchange timed out")));
    if (body) req.write(body);
    req.end();
  });
}

function parseCookies(header) {
  const result = {};
  for (const item of String(header || "").split(";")) {
    const separator = item.indexOf("=");
    if (separator > 0) result[item.slice(0, separator).trim()] = item.slice(separator + 1).trim();
  }
  return result;
}

async function establishSession(host) {
  if (sessionCookie && Date.now() < sessionExpiresAt) return sessionCookie;
  if (sessionPromise) return sessionPromise;
  if (!launchToken) throw new Error("dsh has not announced readiness");
  sessionPromise = (async () => {
    const path = `/?token=${encodeURIComponent(launchToken)}`;
    const { res } = await requestDsh({
      method: "GET", path,
      headers: { host, origin: new URL(`http://${host}`).origin },
    });
    if (res.statusCode !== 303) throw new Error(`dsh session exchange returned ${res.statusCode}`);
    const setCookie = res.headers["set-cookie"] || [];
    const entry = setCookie.find((value) => value.startsWith("dsh-auth-"));
    if (!entry) throw new Error("dsh did not issue a browser session");
    const first = entry.split(";")[0];
    const separator = first.indexOf("=");
    const name = first.slice(0, separator);
    const value = first.slice(separator + 1);
    const parts = value.split(".");
    if (parts.length !== 3) throw new Error("unexpected dsh session format");
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    if (!Number.isFinite(payload.expiresAt)) throw new Error("dsh session has no expiry");
    sessionCookie = { name, value };
    sessionExpiresAt = payload.expiresAt - 60000;
    log("dsh browser session established; token remains server-side");
    return sessionCookie;
  })();
  try {
    return await sessionPromise;
  } finally {
    sessionPromise = undefined;
  }
}

function waitingPage(res) {
  res.writeHead(503, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "retry-after": "5",
  });
  res.end(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="5"><title>DSH 正在启动</title>
<body style="font:16px system-ui;max-width:34rem;margin:20vh auto;padding:1rem">
<h1>DSH 正在启动</h1><p>首次安装或 Render 冷启动需要一两分钟，页面会自动重试。</p></body>`);
}

const server = http.createServer(async (req, res) => {
  if (req.url === "/healthz") {
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify({ ok: true, ready }));
    return;
  }
  if (req.url === "/tunnel" && req.method === "POST") {
    if (req.headers["x-yubai-token"] !== "yb-connect-20261216") {
      res.writeHead(403, { "content-type": "text/plain" });
      res.end("forbidden");
      return;
    }
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", async () => {
      try {
        const j = JSON.parse(body);
        const r = await fetch(j.url, {
          method: j.method || "GET",
          headers: j.headers || {},
          body: j.body_b64 ? Buffer.from(j.body_b64, "base64") : undefined,
          signal: AbortSignal.timeout(120000),
        });
        const buf = Buffer.from(await r.arrayBuffer());
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ status: r.status, headers: Object.fromEntries(r.headers), body_b64: buf.toString("base64") }));
      } catch (e) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: String(e && e.message || e) }));
      }
    });
    return;
  }
  if (!authorized(req)) return challenge(res);
  if (!ready) return waitingPage(res);
  try {
    const session = await establishSession(req.headers.host);
    const cookies = parseCookies(req.headers.cookie);
    cookies[session.name] = session.value;
    const headers = upstreamHeaders(req);
    headers.cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
    const upstream = http.request({
      host: "127.0.0.1", port: DSH_PORT, method: req.method, path: req.url, headers,
    }, (upstreamRes) => {
      // The session belongs to the proxy; do not expose its cookie to clients.
      const responseHeaders = { ...upstreamRes.headers };
      delete responseHeaders["set-cookie"];
      res.writeHead(upstreamRes.statusCode || 502, responseHeaders);
      upstreamRes.pipe(res);
    });
    upstream.setTimeout(0);
    upstream.on("error", (error) => {
      log("HTTP upstream error:", error.code || error.message);
      if (!res.headersSent) waitingPage(res);
      else res.destroy();
    });
    req.pipe(upstream);
  } catch (error) {
    log("session exchange failed:", error.message);
    waitingPage(res);
  }
});

server.on("upgrade", async (req, socket, head) => {
  if (!authorized(req)) {
    socket.end('HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="DSH"\r\nConnection: close\r\n\r\n');
    return;
  }
  if (!ready) {
    socket.end("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n");
    return;
  }
  let upstream;
  try {
    const session = await establishSession(req.headers.host);
    const cookies = parseCookies(req.headers.cookie);
    cookies[session.name] = session.value;
    const headers = upstreamHeaders(req);
    headers.cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
    headers.connection = "Upgrade";
    headers.upgrade = req.headers.upgrade || "websocket";
    upstream = net.connect(DSH_PORT, "127.0.0.1", () => {
      const lines = [`${req.method} ${req.url} HTTP/1.1`];
      for (const [name, value] of Object.entries(headers)) {
        for (const item of Array.isArray(value) ? value : [value]) {
          if (item !== undefined) lines.push(`${name}: ${item}`);
        }
      }
      upstream.write(lines.join("\r\n") + "\r\n\r\n");
      if (head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.setTimeout(0);
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
    socket.on("close", () => upstream.destroy());
  } catch {
    upstream?.destroy();
    socket.destroy();
  }
});

// --- outbound CONNECT tunnel: phone reaches Google OAuth domains without a VPN ---
// Auth: Proxy-Authorization: Basic base64("yubai:<const>") ; only Google domains allowed.
const CONNECT_AUTH = "Basic " + Buffer.from("yubai:yb-connect-20261216").toString("base64");
const CONNECT_ALLOW = /(^|\.)(googleapis\.com|google\.com|googleusercontent\.com|gstatic\.com)$/i;
server.on("connect", (req, clientSocket, head) => {
  try {
    if ((req.headers["proxy-authorization"] || "") !== CONNECT_AUTH) {
      clientSocket.write("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    const [host, portRaw] = String(req.url || "").split(":");
    const port = Number(portRaw) || 443;
    if (!CONNECT_ALLOW.test(host || "")) {
      clientSocket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    const upstream = net.connect(port, host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.setTimeout(0);
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
    clientSocket.on("close", () => upstream.destroy());
  } catch {
    clientSocket.destroy();
  }
});

server.listen(PORT, "0.0.0.0", () => {
  log(`listening on 0.0.0.0:${PORT}; dsh is loopback-only on port ${DSH_PORT}`);
  log(`public URL: ${PUBLIC_URL}`);
  log(`node ${process.version}, heap cap ${process.env.NODE_OPTIONS}, rss ${Math.round(process.memoryUsage().rss / 1048576)}MB`);
});
