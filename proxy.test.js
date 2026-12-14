import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const dshBin = process.env.DSH_BIN || path.join(root, "node_modules", "@deepseek-ai", "dsh", "lib", "bin.js");
const publicPort = Number(process.env.TEST_PUBLIC_PORT || 3998);
const dshPort = Number(process.env.TEST_DSH_PORT || 3997);
const password = "local-test-password";
const basic = `Basic ${Buffer.from(`admin:${password}`).toString("base64")}`;

function get(port, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port, path: "/", headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.on("error", reject);
    req.setTimeout(20000, () => req.destroy(new Error("request timeout")));
  });
}

function startProxy(env = {}) {
  return spawn(process.execPath, [path.join(root, "proxy.js")], {
    env: {
      ...process.env, PORT: String(publicPort), DSH_PORT: String(dshPort), ACCESS_PASSWORD: password,
      PUBLIC_URL: `http://127.0.0.1:${publicPort}`, DSH_BIN: dshBin,
      DSH_HOME: mkdtempSync(path.join(tmpdir(), "dsh-render-test-")), ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

test("requires a password before starting any service", () => {
  const child = startProxy({ ACCESS_PASSWORD: "" });
  return new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code) => {
      assert.equal(code, 1);
      resolve();
    });
  });
});

test("password, browser session, HTML and WebSocket are protected", { timeout: 90000 }, async (t) => {
  assert.ok(existsSync(dshBin), `Install dependencies or set DSH_BIN for the integration test: ${dshBin}`);
  const child = startProxy();
  let logs = "";
  child.stdout.on("data", (chunk) => { logs += chunk; });
  child.stderr.on("data", (chunk) => { logs += chunk; });
  const exited = once(child, "exit").then(([code, signal]) => {
    throw new Error(`proxy exited before the test completed: code=${code}, signal=${signal}\n${logs}`);
  });
  t.after(() => child.kill("SIGTERM"));
  let html;
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      const response = await Promise.race([get(publicPort, { authorization: basic }), exited]);
      if (response.status === 200) {
        html = response;
        break;
      }
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  assert.ok(html, "DSH did not become ready");
  assert.match(html.body, /<title>DeepSeek Harness<\/title>/);
  assert.equal(html.headers["set-cookie"], undefined);
  assert.doesNotMatch(html.body, /token=|dsh-auth-/);

  const anonymous = await get(publicPort);
  assert.equal(anonymous.status, 401);
  assert.match(anonymous.headers["www-authenticate"], /^Basic /);
  const wrong = await get(publicPort, { authorization: `Basic ${Buffer.from("admin:wrong").toString("base64")}` });
  assert.equal(wrong.status, 401);
  const health = await new Promise((resolve, reject) => {
    http.get(`http://127.0.0.1:${publicPort}/healthz`, (res) => {
      res.resume();
      res.on("end", () => resolve(res));
    }).on("error", reject);
  });
  assert.equal(health.statusCode, 200);

  for (const [name, authorization, expected] of [
    ["anonymous", undefined, 401], ["wrong", `Basic ${Buffer.from("admin:wrong").toString("base64")}`, 401], ["valid", basic, 101],
  ]) {
    const result = await new Promise((resolve, reject) => {
      const req = http.request({
        host: "127.0.0.1", port: publicPort, path: "/api/remote.mux",
        headers: {
          connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13",
          "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==", origin: `http://127.0.0.1:${publicPort}`,
          ...(authorization ? { authorization } : {}),
        },
      });
      req.on("upgrade", (res, socket) => {
        socket.destroy();
        resolve(res.statusCode);
      });
      req.on("response", (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      });
      req.on("error", reject);
      req.end();
    });
    assert.equal(result, expected, `${name} WebSocket`);
  }
});
