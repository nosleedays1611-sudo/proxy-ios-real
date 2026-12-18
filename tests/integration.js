"use strict";

const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

const APP_PORT = 3100;
const GENERATOR_PORT = 4101;
const DISCORD_PORT = 4102;
const APP = `http://127.0.0.1:${APP_PORT}`;
const secret = "test-sync-secret-with-at-least-32-characters";
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "proxy-ios-site-test-"));
let appProcess;
let appLog = "";
let checks = 0;
const keys = new Map([
  ["PROXY-IOS-BASIC1", { plan: "basic", duration: "1", status: "unused", bound: null, expires: null, used: 0 }],
  ["PROXY-IOS-ADVAN1", { plan: "advanced", duration: "30", status: "unused", bound: null, expires: null, used: 0 }],
  ["PROXY-IOS-PAUSE1", { plan: "basic", duration: "1", status: "paused", bound: null, expires: null, used: 0 }],
]);
function ok(value, label) { assert.ok(value, label); checks++; }
function equal(actual, expected, label) { assert.equal(actual, expected, label); checks++; }
function json(res, status, data) { const raw = JSON.stringify(data); res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(raw) }); res.end(raw); }
async function body(req) { let raw = ""; for await (const chunk of req) raw += chunk; return raw ? JSON.parse(raw) : {}; }
function license(row, ip) { return { ok: true, status: row.status, plan: row.plan, duration: row.duration, bound_ipv4: ip, activated_at: Date.now(), expires_at: row.expires, used: row.used, remaining: 10 - row.used, limit: 10 }; }
function listen(port, handler) { const server = http.createServer(handler); return new Promise(resolve => server.listen(port, "127.0.0.1", () => resolve(server))); }

async function main() {
const generator = await listen(GENERATOR_PORT, async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname === "/api/client/activate" && req.method === "POST") {
    const input = await body(req), row = keys.get(input.key);
    if (!row) return json(res, 404, { error: "invalid_key" });
    if (!["unused", "active"].includes(row.status)) return json(res, 403, { error: row.status });
    if (row.bound && row.bound !== input.ipv4) return json(res, 403, { error: "ipv4_mismatch" });
    row.status = "active"; row.bound = input.ipv4;
    if (!row.expires && row.duration !== "lifetime") row.expires = Date.now() + Number(row.duration) * 86400000;
    return json(res, 200, license(row, input.ipv4));
  }
  if (url.pathname === "/api/client/ip-changes" && req.method === "GET") {
    if (req.headers["x-proxy-sync-secret"] !== secret) return json(res, 401, { error: "unauthorized" });
    const row = keys.get(url.searchParams.get("key"));
    if (!row) return json(res, 404, { error: "invalid_key" });
    return json(res, 200, { ok: true, status: row.status, plan: row.plan, duration: row.duration, bound_ipv4: row.bound, used: row.used, remaining: 10 - row.used, limit: 10 });
  }
  if (url.pathname === "/api/client/sync-ipv4" && req.method === "POST") {
    if (req.headers["x-proxy-sync-secret"] !== secret) return json(res, 401, { error: "unauthorized" });
    const input = await body(req), row = keys.get(input.key);
    if (!row) return json(res, 404, { error: "invalid_key" });
    if (row.status !== "active") return json(res, 403, { error: row.status });
    if (row.used >= 10 && row.bound !== input.ipv4) return json(res, 409, { error: "ip_change_limit_reached" });
    const previous = row.bound, changed = previous !== input.ipv4;
    if (changed) row.used++; row.bound = input.ipv4;
    return json(res, 200, { ...license(row, input.ipv4), changed, previous_ipv4: previous });
  }
  json(res, 404, { error: "not_found" });
});
const discordServer = await listen(DISCORD_PORT, async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname === "/oauth2/token" && req.method === "POST") {
    let raw = ""; for await (const chunk of req) raw += chunk;
    return json(res, 200, { access_token: `token-${new URLSearchParams(raw).get("code") || "first"}` });
  }
  if (url.pathname === "/users/@me") {
    const authorization = String(req.headers.authorization || "");
    const second = authorization.includes("second"), third = authorization.includes("third");
    return json(res, 200, third ? { id: "323456789012345678", username: "terceiro", global_name: "Terceiro Usuário", avatar: null } : second ? { id: "223456789012345678", username: "segundo", global_name: "Segundo Usuário", avatar: null } : { id: "123456789012345678", username: "teste", global_name: "Usuário Teste", avatar: null });
  }
  json(res, 404, { error: "not_found" });
});

async function request(endpoint, { method = "GET", token, body: payload, ip = "8.8.8.8", redirect = "follow" } = {}) {
  const headers = { Accept: "application/json", "x-proxy-test-ipv4": ip };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (payload !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(APP + endpoint, { method, headers, body: payload === undefined ? undefined : JSON.stringify(payload), redirect });
  const type = response.headers.get("content-type") || "";
  const data = type.includes("application/json") ? await response.json() : type.includes("text/html") ? await response.text() : await response.arrayBuffer();
  return { response, data };
}
async function discord(ip = "8.8.8.8", code = "first") {
  const start = await request("/api/auth/discord/start", { method: "POST", body: {}, ip });
  equal(start.response.status, 200, "Discord inicia");
  const url = new URL(start.data.url);
  equal(url.origin, "https://discord.com", "OAuth oficial do Discord");
  const state = url.searchParams.get("state");
  ok(state, "State temporário criado");
  const callback = await request(`/api/auth/discord/callback?code=${code}&state=${encodeURIComponent(state)}`, { ip, redirect: "manual" });
  equal(callback.response.status, 302, "Callback redireciona");
  const completion = new URL(callback.response.headers.get("location"), APP).searchParams.get("discord_auth");
  ok(completion, "Conclusão temporária retornada");
  const complete = await request("/api/auth/discord/complete", { method: "POST", body: { code: completion }, ip });
  equal(complete.response.status, 200, "Discord concluído");
  return complete.data;
}
async function activate(key, ip, code) {
  const completed = await discord(ip, code);
  ok(completed.requires_key, "Key exigida no primeiro vínculo");
  const result = await request("/api/auth/activate", { method: "POST", body: { key, discord_grant: completed.discord_grant }, ip });
  return { result, grant: completed.discord_grant };
}
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const response = await fetch(`${APP}/api/health`); if (response.ok) return; } catch { /* aguardando */ }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Servidor não iniciou: ${appLog}`);
}
async function cleanup() {
  if (appProcess && !appProcess.killed) { appProcess.kill("SIGTERM"); await new Promise(resolve => { appProcess.once("exit", resolve); setTimeout(resolve, 3000); }); }
  await Promise.all([generator, discordServer].map(server => new Promise(resolve => server.close(resolve))));
  fs.rmSync(temp, { recursive: true, force: true });
}

try {
  appProcess = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    env: { ...process.env, PORT: APP_PORT, NODE_ENV: "test", PROXY_AUTH_TEST_MODE: "true", PUBLIC_APP_URL: APP, PROXY_DB_PATH: path.join(temp, "test.sqlite"), PROXY_PROFILE_PATH: path.join(__dirname, "..", "Proxy-iOS-VPN.mobileconfig"), DISCORD_CLIENT_ID: "test-client", DISCORD_CLIENT_SECRET: "test-secret", DISCORD_REDIRECT_URI: `${APP}/api/auth/discord/callback`, DISCORD_API_BASE_URL: `http://127.0.0.1:${DISCORD_PORT}`, PROXY_GENERATOR_URL: `http://127.0.0.1:${GENERATOR_PORT}`, PROXY_IP_SYNC_SECRET: secret },
    stdio: ["ignore", "pipe", "pipe"],
  });
  appProcess.stdout.on("data", chunk => { appLog += chunk; }); appProcess.stderr.on("data", chunk => { appLog += chunk; });
  await waitReady();

  const home = await request("/");
  equal(home.response.status, 200, "HTML principal servido");
  ok(home.data.includes("PROXY iOS") && home.data.includes("HS alto + pescoço"), "HTML completo do PROXY iOS");
  ok(!home.data.includes("REMOTE iOS") && !home.data.includes("react"), "Sem marca ou framework do projeto errado");
  ok(home.data.includes("<style>") && home.data.includes("<script>"), "CSS e JavaScript incorporados");
  const version = await request("/api/proxy/version");
  equal(version.data.build, "2026-12-18-proxy-ios-node-v1", "Build Node correto");
  equal(version.data.manual_ipv4_required, false, "IPv4 manual desativado");
  equal(version.data.vpn_connection, "later", "Conexão VPN separada para etapa posterior");

  const pending = await discord();
  ok(/^[a-f0-9]{64}$/.test(pending.discord_grant), "Grant de 64 hex");
  const malformed = await request("/api/auth/activate", { method: "POST", body: { key: "REMOTE-IOS-ABC123", discord_grant: pending.discord_grant } });
  equal(malformed.response.status, 400, "Key REMOTE rejeitada");
  const paused = await request("/api/auth/activate", { method: "POST", body: { key: "PROXY-IOS-PAUSE1", discord_grant: pending.discord_grant } });
  equal(paused.response.status, 403, "Key pausada bloqueada");
  const activated = await request("/api/auth/activate", { method: "POST", body: { key: "PROXY-IOS-BASIC1", discord_grant: pending.discord_grant } });
  equal(activated.response.status, 200, "Ativação Basic");
  const basic = activated.data;
  equal(basic.plan, "basic", "Plano Basic");
  equal(basic.ipv4, "8.8.8.8", "IPv4 automático");
  ok(basic.token.length > 20, "Token opaco emitido");
  equal(basic.config.enabled, false, "Painel começa desligado");
  const reused = await request("/api/auth/activate", { method: "POST", body: { key: "PROXY-IOS-BASIC1", discord_grant: pending.discord_grant } });
  equal(reused.response.status, 403, "Grant não pode ser reutilizado");

  const me = await request("/api/auth/me", { token: basic.token });
  equal(me.data.key, "PROXY-IOS-BASIC1", "Sessão restaurada");
  equal(me.data.token, undefined, "Token não vaza novamente");
  const noAuthDownload = await request("/api/download/profile");
  equal(noAuthDownload.response.status, 401, "Perfil protegido");
  const download = await request("/api/download/profile", { token: basic.token });
  equal(download.response.status, 200, "Download autenticado");
  ok(download.response.headers.get("content-type").includes("application/x-apple-aspen-config"), "MIME correto");
  ok(download.data.byteLength > 10000, "Perfil completo");

  const forbidden = await request("/api/config", { method: "POST", token: basic.token, body: { config: { selectedOption: null, enabled: false, loginHistory: true } } });
  equal(forbidden.response.status, 403, "Histórico bloqueado no Basic no servidor");
  const invalid = await request("/api/config", { method: "POST", token: basic.token, body: { config: { selectedOption: null, enabled: true, loginHistory: false } } });
  equal(invalid.response.status, 400, "Ativação sem opção rejeitada");
  const first = await request("/api/config", { method: "POST", token: basic.token, body: { config: { selectedOption: "hs_high_neck", enabled: true, loginHistory: false } } });
  equal(first.data.config.selectedOption, "hs_high_neck", "HS alto + pescoço");
  const second = await request("/api/config", { method: "POST", token: basic.token, body: { config: { selectedOption: "hs_neck", enabled: true, loginHistory: false } } });
  equal(second.data.config.selectedOption, "hs_neck", "Troca para HS pescoço");
  const off = await request("/api/config", { method: "POST", token: basic.token, body: { config: { selectedOption: null, enabled: false, loginHistory: false } } });
  equal(off.data.config.enabled, false, "Todas desligadas");
  equal(off.data.config.selectedOption, null, "Seleção zerada");
  const restoredConfig = await request("/api/config", { token: basic.token });
  equal(restoredConfig.data.config.enabled, false, "Configuração persistida");

  const usage = await request("/api/ipv4/usage", { token: basic.token });
  equal(usage.data.limit, 10, "Dez trocas");
  equal(usage.data.remaining, 10, "Primeiro vínculo não consome");
  const same = await request("/api/ipv4/sync", { method: "POST", token: basic.token, body: {}, ip: "8.8.8.8" });
  equal(same.data.changed, false, "Mesmo IP não consome");
  const changed = await request("/api/ipv4/sync", { method: "POST", token: basic.token, body: {}, ip: "1.1.1.1" });
  equal(changed.data.changed, true, "Troca confirmada");
  equal(changed.data.remaining, 9, "Troca descontada");
  equal(changed.data.ipv4, "1.1.1.1", "Novo IP persistido");

  const advancedActivation = await activate("PROXY-IOS-ADVAN1", "9.9.9.9", "second");
  equal(advancedActivation.result.response.status, 200, "Ativação Advanced");
  const advanced = advancedActivation.result.data;
  equal(advanced.plan, "advanced", "Plano Advanced");
  const history = await request("/api/config", { method: "POST", token: advanced.token, body: { config: { selectedOption: null, enabled: false, loginHistory: true } }, ip: "9.9.9.9" });
  equal(history.response.status, 200, "Advanced ativa Histórico");
  const third = await request("/api/config", { method: "POST", token: advanced.token, body: { config: { selectedOption: "hs_high", enabled: true, loginHistory: true } }, ip: "9.9.9.9" });
  equal(third.data.config.selectedOption, "hs_high", "HS alto");
  equal(third.data.config.loginHistory, true, "Histórico persistido");
  const cross = await activate("PROXY-IOS-ADVAN1", "8.8.8.8", "third");
  equal(cross.result.response.status, 403, "Key não muda de Discord");
  equal(cross.result.data.error, "key_discord_mismatch", "Vínculo cruzado correto");

  const logout = await request("/api/auth/logout", { method: "POST", token: basic.token, body: {}, ip: "1.1.1.1" });
  equal(logout.response.status, 200, "Logout");
  const revoked = await request("/api/auth/me", { token: basic.token, ip: "1.1.1.1" });
  equal(revoked.response.status, 401, "Token revogado");
  console.log(`Integration checks passed: ${checks}`);
  await cleanup();
} catch (error) {
  console.error(error);
  await cleanup();
  process.exitCode = 1;
}
}
main().catch(error => { console.error(error); process.exit(1); });
