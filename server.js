"use strict";

require("dotenv").config();
const path = require("node:path");
const fs = require("node:fs");
const net = require("node:net");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const express = require("express");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

const ROOT = __dirname;
const BUILD = "2026-12-18-proxy-ios-node-v1";
const KEY_RE = /^PROXY-IOS-[A-Z0-9]{6}$/;
const OPTIONS = new Set(["hs_high_neck", "hs_neck", "hs_high"]);
const SESSION_DAYS = 30;
const COOKIE = "proxyios_session";
const PRODUCTION = process.env.NODE_ENV === "production";
const GENERATOR = String(process.env.PROXY_GENERATOR_URL || "https://proxygenerator.shardweb.app").replace(/\/+$/, "");
const PUBLIC_URL = String(process.env.PUBLIC_APP_URL || "https://pedradaios.xyz").replace(/\/+$/, "");

class ApiError extends Error {
  constructor(code, status = 400) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

const dbPath = path.resolve(ROOT, process.env.PROXY_DB_PATH || "./data/proxy-ios.sqlite");
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new DatabaseSync(dbPath);
db.exec("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discord_id TEXT NOT NULL UNIQUE,
  username TEXT NOT NULL,
  global_name TEXT,
  avatar TEXT,
  access_key TEXT UNIQUE,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  payload TEXT,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS grants_expiry ON grants(expires_at);
CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  access_key TEXT NOT NULL,
  ipv4 TEXT NOT NULL,
  access_plan TEXT NOT NULL,
  duration TEXT NOT NULL,
  license_expires_ms INTEGER,
  selected_option TEXT,
  enabled INTEGER NOT NULL DEFAULT 0,
  login_history INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_ipv4 ON sessions(ipv4);
`);

function hash(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}
function token(hex = false) {
  const value = crypto.randomBytes(32);
  return hex ? value.toString("hex") : value.toString("base64url");
}
function now() { return Date.now(); }
function one(sql, ...params) { return db.prepare(sql).get(...params); }
function run(sql, ...params) { return db.prepare(sql).run(...params); }
function transaction(callback) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const value = callback();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}
function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}
function cleanText(value, max) {
  return typeof value === "string" ? value.slice(0, max) : null;
}
function discordProfile(value) {
  if (!value || !/^\d{17,20}$/.test(String(value.id || "")) || typeof value.username !== "string") {
    throw new ApiError("discord_profile_failed", 502);
  }
  return {
    id: String(value.id),
    username: value.username.slice(0, 100),
    global_name: cleanText(value.global_name, 160),
    avatar: cleanText(value.avatar, 255),
  };
}
function parseCookies(req) {
  const result = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const index = part.indexOf("=");
    if (index < 1) continue;
    try { result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim()); } catch { /* ignora cookie inválido */ }
  }
  return result;
}
function sessionToken(req) {
  const authorization = String(req.headers.authorization || "");
  return authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : parseCookies(req)[COOKIE] || "";
}
function setSessionCookie(res, value) {
  const parts = [`${COOKIE}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax", `Max-Age=${SESSION_DAYS * 86400}`];
  if (PRODUCTION) parts.push("Secure");
  res.append("Set-Cookie", parts.join("; "));
}
function clearSessionCookie(res) {
  const parts = [`${COOKIE}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (PRODUCTION) parts.push("Secure");
  res.append("Set-Cookie", parts.join("; "));
}
function isPublicIPv4(value) {
  const ip = String(value || "").trim().replace(/^::ffff:/, "");
  if (!net.isIPv4(ip)) return false;
  const [a, b, c] = ip.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}
function requestIPv4(req) {
  if (!PRODUCTION && process.env.PROXY_AUTH_TEST_MODE === "true") {
    const test = req.get("x-proxy-test-ipv4");
    if (isPublicIPv4(test)) return test.replace(/^::ffff:/, "");
  }
  const hops = Math.max(1, Math.min(10, Number(process.env.TRUST_PROXY_HOPS || 1)));
  const forwarded = String(req.headers["x-forwarded-for"] || "").split(",").map(v => v.trim()).filter(Boolean);
  const candidates = forwarded.length ? forwarded : [String(req.headers["x-real-ip"] || req.socket.remoteAddress || "")];
  const selected = candidates[Math.max(0, candidates.length - hops)] || "";
  return isPublicIPv4(selected) ? selected.replace(/^::ffff:/, "") : "";
}
function redirectUri() {
  return String(process.env.DISCORD_REDIRECT_URI || "").trim() || `${PUBLIC_URL}/api/auth/discord/callback`;
}

async function generatorRequest(endpoint, { method = "GET", body, sync = false } = {}) {
  const headers = { Accept: "application/json", "User-Agent": "Proxy-iOS-Site/1.0" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (sync) {
    const secret = String(process.env.PROXY_IP_SYNC_SECRET || "").trim();
    if (secret.length < 32) throw new ApiError("sync_service_not_configured", 503);
    headers["X-Proxy-Sync-Secret"] = secret;
  }
  let response;
  try {
    response = await fetch(GENERATOR + endpoint, {
      method, headers, cache: "no-store",
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    throw new ApiError("generator_unavailable", 502);
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (sync && response.status === 401) throw new ApiError("generator_sync_secret_mismatch", 502);
    const status = [400, 403, 404, 409, 503].includes(response.status) ? response.status : 502;
    throw new ApiError(typeof data.error === "string" ? data.error : "generator_request_failed", status);
  }
  return data;
}
function licenseFrom(data, ipv4) {
  if (
    data.ok !== true || data.status !== "active" || data.bound_ipv4 !== ipv4 ||
    typeof data.duration !== "string" ||
    (data.expires_at !== null && typeof data.expires_at !== "number")
  ) throw new ApiError("generator_response_incompatible", 502);
  return {
    plan: data.duration,
    access_plan: data.plan === "advanced" ? "advanced" : "basic",
    status: "active",
    expires_at: data.expires_at,
    activated_at: typeof data.activated_at === "number" ? data.activated_at : null,
  };
}
async function activateLicense(key, ipv4) {
  const data = await generatorRequest("/api/client/activate", { method: "POST", body: { key, ipv4 } });
  return licenseFrom(data, ipv4);
}
async function ipUsage(key) {
  const data = await generatorRequest(`/api/client/ip-changes?key=${encodeURIComponent(key)}`, { sync: true });
  if (data.ok !== true || !Number.isInteger(data.used) || !Number.isInteger(data.remaining) || data.limit !== 10 || data.remaining !== 10 - Number(data.used)) {
    throw new ApiError("generator_response_incompatible", 502);
  }
  return { used: Number(data.used), remaining: Number(data.remaining), limit: 10 };
}
async function synchronizeIpv4(key, ipv4) {
  const data = await generatorRequest("/api/client/sync-ipv4", { method: "POST", body: { key, ipv4 }, sync: true });
  const license = licenseFrom(data, ipv4);
  if (!Number.isInteger(data.used) || !Number.isInteger(data.remaining) || data.limit !== 10 || data.remaining !== 10 - Number(data.used)) {
    throw new ApiError("generator_response_incompatible", 502);
  }
  return {
    license, changed: data.changed === true,
    previous_ipv4: typeof data.previous_ipv4 === "string" ? data.previous_ipv4 : null,
    used: Number(data.used), remaining: Number(data.remaining), limit: 10,
  };
}
function createGrant(kind, discord, ttlSeconds, hex = false) {
  const raw = token(hex);
  run("INSERT INTO grants(token_hash,kind,payload,expires_at) VALUES(?,?,?,?)", hash(raw), kind, discord ? JSON.stringify(discord) : null, now() + ttlSeconds * 1000);
  return raw;
}
function readGrant(raw, kind, consume) {
  if (!raw || raw.length > 160) throw new ApiError("discord_state_invalid", 400);
  const grant = one("SELECT * FROM grants WHERE token_hash=? AND kind=?", hash(raw), kind);
  if (!grant || grant.consumed_at || grant.expires_at <= now()) {
    throw new ApiError(kind === "key_grant" ? "discord_authorization_required" : "discord_code_expired", 403);
  }
  if (consume) {
    const result = run("UPDATE grants SET consumed_at=? WHERE id=? AND consumed_at IS NULL", now(), grant.id);
    if (!result.changes) throw new ApiError("discord_code_expired", 403);
  }
  if (!grant.payload) return null;
  try { return discordProfile(JSON.parse(grant.payload)); } catch { throw new ApiError("discord_profile_failed", 502); }
}
function findUserByDiscord(id) { return one("SELECT * FROM users WHERE discord_id=?", id); }
function findUserByKey(key) { return one("SELECT * FROM users WHERE access_key=?", key); }
function saveDiscord(discord, key) {
  const existing = findUserByDiscord(discord.id);
  if (existing) {
    run("UPDATE users SET username=?,global_name=?,avatar=?,access_key=?,updated_at=? WHERE id=?", discord.username, discord.global_name, discord.avatar, key === undefined ? existing.access_key : key, now(), existing.id);
  } else {
    run("INSERT INTO users(discord_id,username,global_name,avatar,access_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", discord.id, discord.username, discord.global_name, discord.avatar, key === undefined ? null : key, now(), now());
  }
  return findUserByDiscord(discord.id);
}
function configFrom(session, plan = session.access_plan) {
  const selectedOption = OPTIONS.has(session.selected_option) ? session.selected_option : null;
  return {
    selectedOption,
    enabled: Boolean(session.enabled && selectedOption),
    loginHistory: plan === "advanced" && Boolean(session.login_history),
  };
}
function userDiscord(user) {
  return { id: user.discord_id, username: user.username, global_name: user.global_name, avatar: user.avatar };
}
function payload(session, user, license, rawToken) {
  return {
    ok: true, server_build: BUILD, auth_flow: "discord_then_key",
    key: session.access_key, ipv4: session.ipv4, token: rawToken || undefined,
    discord: userDiscord(user), plan: license.access_plan, license,
    config: configFrom(session, license.access_plan),
  };
}
function createSession(res, user, key, ipv4, license) {
  const raw = token();
  const time = now();
  const result = run(`INSERT INTO sessions(
    token_hash,user_id,access_key,ipv4,access_plan,duration,license_expires_ms,
    selected_option,enabled,login_history,created_at,last_seen_at,expires_at
  ) VALUES(?,?,?,?,?,?,?,NULL,0,0,?,?,?)`, hash(raw), user.id, key, ipv4, license.access_plan, license.plan, license.expires_at, time, time, time + SESSION_DAYS * 86400000);
  const session = one("SELECT * FROM sessions WHERE id=?", result.lastInsertRowid);
  setSessionCookie(res, raw);
  return payload(session, user, license, raw);
}
function joinSession(raw) {
  if (!raw || raw.length > 160) throw new ApiError("unauthorized", 401);
  const row = one(`SELECT s.*, u.id AS uid,u.discord_id,u.username,u.global_name,u.avatar,u.access_key AS user_key
    FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`, hash(raw));
  if (!row || row.revoked_at || row.expires_at <= now() || !row.user_key || row.user_key !== row.access_key) {
    throw new ApiError("unauthorized", 401);
  }
  return {
    session: row,
    user: { id: row.uid, discord_id: row.discord_id, username: row.username, global_name: row.global_name, avatar: row.avatar, access_key: row.user_key },
  };
}
async function authenticate(req, validate = true) {
  const joined = joinSession(sessionToken(req));
  let license = {
    plan: joined.session.duration,
    access_plan: joined.session.access_plan === "advanced" ? "advanced" : "basic",
    status: "active", expires_at: joined.session.license_expires_ms,
  };
  if (validate) license = await activateLicense(joined.session.access_key, joined.session.ipv4);
  const history = license.access_plan === "advanced" && joined.session.login_history ? 1 : 0;
  run("UPDATE sessions SET access_plan=?,duration=?,license_expires_ms=?,login_history=?,last_seen_at=? WHERE id=?", license.access_plan, license.plan, license.expires_at, history, now(), joined.session.id);
  Object.assign(joined.session, { access_plan: license.access_plan, duration: license.plan, license_expires_ms: license.expires_at, login_history: history, last_seen_at: now() });
  return { ...joined, license, token: sessionToken(req) };
}

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", Math.max(1, Math.min(10, Number(process.env.TRUST_PROXY_HOPS || 1))));
app.use(helmet({
  crossOriginEmbedderPolicy: false,
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https://cdn.discordapp.com"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'", "data:"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      objectSrc: ["'none'"],
    },
  },
}));
app.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  res.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  next();
});
app.use(express.json({ limit: "16kb", type: "application/json" }));
const authLimit = rateLimit({ windowMs: 60000, limit: 12, standardHeaders: "draft-8", legacyHeaders: false, message: { error: "rate_limited" } });
const activationLimit = rateLimit({ windowMs: 60000, limit: 10, standardHeaders: "draft-8", legacyHeaders: false, message: { error: "rate_limited" } });
const writeLimit = rateLimit({ windowMs: 60000, limit: 90, standardHeaders: "draft-8", legacyHeaders: false, message: { error: "rate_limited" } });

app.get("/api/health", (req, res) => res.json({ ok: true, service: "proxyios", build: BUILD }));
app.get("/api/proxy/version", (req, res) => res.json({
  ok: true, service: "proxyios", build: BUILD, server_build: BUILD,
  auth_flow: "discord_then_key", discord_required: true,
  discord_enabled: Boolean(process.env.DISCORD_CLIENT_ID && process.env.DISCORD_CLIENT_SECRET),
  manual_ipv4_required: false, automatic_ipv4: true,
  key_prefix: "PROXY-IOS-", plans: ["basic", "advanced"], vpn_connection: "later",
}));

app.post("/api/auth/discord/start", authLimit, asyncRoute(async (req, res) => {
  const id = String(process.env.DISCORD_CLIENT_ID || "").trim();
  const secret = String(process.env.DISCORD_CLIENT_SECRET || "").trim();
  if (!id || !secret) throw new ApiError("discord_not_configured", 503);
  const state = createGrant("oauth_state", null, 600);
  const url = new URL("https://discord.com/oauth2/authorize");
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", id);
  url.searchParams.set("scope", "identify");
  url.searchParams.set("state", state);
  url.searchParams.set("redirect_uri", redirectUri());
  url.searchParams.set("prompt", "consent");
  res.json({ ok: true, url: url.toString() });
}));

app.get("/api/auth/discord/callback", async (req, res) => {
  let target = "/";
  try {
    const code = String(req.query.code || "");
    const state = String(req.query.state || "");
    if (!code) throw new ApiError("discord_code_missing", 400);
    readGrant(state, "oauth_state", true);
    const id = String(process.env.DISCORD_CLIENT_ID || "");
    const secret = String(process.env.DISCORD_CLIENT_SECRET || "");
    if (!id || !secret) throw new ApiError("discord_not_configured", 503);
    const api = String(process.env.DISCORD_API_BASE_URL || "https://discord.com/api").replace(/\/+$/, "");
    const tokenResponse = await fetch(`${api}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams({ client_id: id, client_secret: secret, grant_type: "authorization_code", code, redirect_uri: redirectUri() }),
      signal: AbortSignal.timeout(8000), cache: "no-store",
    });
    if (!tokenResponse.ok) throw new ApiError("discord_exchange_failed", 502);
    const tokenData = await tokenResponse.json();
    if (typeof tokenData.access_token !== "string") throw new ApiError("discord_exchange_failed", 502);
    const profileResponse = await fetch(`${api}/users/@me`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}`, Accept: "application/json" },
      signal: AbortSignal.timeout(8000), cache: "no-store",
    });
    if (!profileResponse.ok) throw new ApiError("discord_profile_failed", 502);
    const discord = discordProfile(await profileResponse.json());
    target = `/?discord_auth=${encodeURIComponent(createGrant("discord_completion", discord, 300))}`;
  } catch (error) {
    target = `/?discord_error=${encodeURIComponent(error instanceof ApiError ? error.code : "discord_failed")}`;
  }
  res.redirect(302, target);
});

app.post("/api/auth/discord/complete", authLimit, asyncRoute(async (req, res) => {
  const discord = readGrant(String(req.body?.code || ""), "discord_completion", true);
  const user = findUserByDiscord(discord.id);
  if (!user?.access_key) {
    const grant = createGrant("key_grant", discord, 900, true);
    return res.json({ ok: true, server_build: BUILD, auth_flow: "discord_then_key", requires_key: true, discord, discord_grant: grant, grant_expires_at: now() + 900000 });
  }
  const ipv4 = requestIPv4(req);
  if (!ipv4) throw new ApiError("client_ip_unavailable", 400);
  const license = await activateLicense(user.access_key, ipv4);
  const saved = saveDiscord(discord);
  res.json({ ...createSession(res, saved, user.access_key, ipv4, license), requires_key: false });
}));

app.post("/api/auth/activate", activationLimit, asyncRoute(async (req, res) => {
  const key = String(req.body?.key || "").trim().toUpperCase();
  const rawGrant = String(req.body?.discord_grant || "");
  if (!KEY_RE.test(key)) throw new ApiError("invalid_key_format", 400);
  const discord = readGrant(rawGrant, "key_grant", false);
  let current = findUserByDiscord(discord.id);
  let owner = findUserByKey(key);
  if (owner && owner.discord_id !== discord.id) throw new ApiError("key_discord_mismatch", 403);
  if (current?.access_key && current.access_key !== key) throw new ApiError("discord_already_linked", 409);
  const ipv4 = requestIPv4(req);
  if (!ipv4) throw new ApiError("client_ip_unavailable", 400);
  const license = await activateLicense(key, ipv4);
  const user = transaction(() => {
    current = findUserByDiscord(discord.id);
    owner = findUserByKey(key);
    if (owner && owner.discord_id !== discord.id) throw new ApiError("key_discord_mismatch", 403);
    if (current?.access_key && current.access_key !== key) throw new ApiError("discord_already_linked", 409);
    const saved = saveDiscord(discord, key);
    readGrant(rawGrant, "key_grant", true);
    return saved;
  });
  res.json(createSession(res, user, key, ipv4, license));
}));

app.get("/api/auth/me", asyncRoute(async (req, res) => {
  const { session, user, license } = await authenticate(req);
  res.json(payload(session, user, license));
}));
app.post("/api/auth/logout", writeLimit, asyncRoute(async (req, res) => {
  const { session } = await authenticate(req, false);
  run("UPDATE sessions SET revoked_at=?,enabled=0,selected_option=NULL,login_history=0 WHERE id=?", now(), session.id);
  clearSessionCookie(res);
  res.json({ ok: true });
}));
app.get("/api/config", asyncRoute(async (req, res) => {
  const { session, license } = await authenticate(req);
  res.json({ ok: true, config: configFrom(session, license.access_plan) });
}));
app.post("/api/config", writeLimit, asyncRoute(async (req, res) => {
  const input = req.body?.config;
  if (!input || typeof input !== "object" || typeof input.enabled !== "boolean" || typeof input.loginHistory !== "boolean" || !(input.selectedOption === null || OPTIONS.has(input.selectedOption))) {
    throw new ApiError("invalid_config", 400);
  }
  const { session, license } = await authenticate(req);
  if (input.loginHistory && license.access_plan !== "advanced") throw new ApiError("advanced_required", 403);
  if (input.enabled && !input.selectedOption) throw new ApiError("invalid_config", 400);
  const next = {
    selectedOption: input.enabled ? input.selectedOption : null,
    enabled: input.enabled,
    loginHistory: license.access_plan === "advanced" && input.loginHistory,
  };
  run("UPDATE sessions SET selected_option=?,enabled=?,login_history=? WHERE id=?", next.selectedOption, next.enabled ? 1 : 0, next.loginHistory ? 1 : 0, session.id);
  res.json({ ok: true, config: next });
}));
app.get("/api/proxy/status", asyncRoute(async (req, res) => {
  const { session, user, license } = await authenticate(req);
  res.json({ ...payload(session, user, license), linked: true, linked_ipv4: session.ipv4 });
}));
app.post("/api/heartbeat", writeLimit, asyncRoute(async (req, res) => {
  const { session, user, license } = await authenticate(req);
  res.json(payload(session, user, license));
}));
app.get("/api/ipv4/usage", asyncRoute(async (req, res) => {
  const { session } = await authenticate(req);
  res.json({ ok: true, ...(await ipUsage(session.access_key)) });
}));
app.post("/api/ipv4/sync", writeLimit, asyncRoute(async (req, res) => {
  const { session, user, license, token: raw } = await authenticate(req);
  const ipv4 = requestIPv4(req);
  if (!ipv4) throw new ApiError("client_ip_unavailable", 400);
  if (ipv4 === session.ipv4) return res.json({ ...payload(session, user, license, raw), changed: false, ...(await ipUsage(session.access_key)) });
  const synced = await synchronizeIpv4(session.access_key, ipv4);
  run("UPDATE sessions SET ipv4=?,access_plan=?,duration=?,license_expires_ms=?,login_history=? WHERE id=?", ipv4, synced.license.access_plan, synced.license.plan, synced.license.expires_at, synced.license.access_plan === "advanced" ? session.login_history : 0, session.id);
  Object.assign(session, { ipv4, access_plan: synced.license.access_plan, duration: synced.license.plan, license_expires_ms: synced.license.expires_at });
  res.json({ ...payload(session, user, synced.license, raw), changed: synced.changed, previous_ipv4: synced.previous_ipv4, used: synced.used, remaining: synced.remaining, limit: 10 });
}));
app.get("/api/download/profile", asyncRoute(async (req, res) => {
  await authenticate(req);
  const profile = path.resolve(ROOT, process.env.PROXY_PROFILE_PATH || "./Proxy-iOS-VPN.mobileconfig");
  res.set({ "Content-Type": "application/x-apple-aspen-config", "Content-Disposition": 'inline; filename="Proxy-iOS-VPN.mobileconfig"', "Cache-Control": "no-store" });
  res.sendFile(profile);
}));

app.get(["/", "/index.html"], (req, res) => res.sendFile(path.join(ROOT, "index.html")));
app.use("/api", (req, res) => res.status(404).json({ error: "not_found" }));
app.use((req, res) => res.status(404).send("Not Found"));
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error?.type === "entity.too.large") return res.status(413).json({ error: "body_too_large" });
  if (error instanceof SyntaxError && error?.status === 400) return res.status(400).json({ error: "invalid_json" });
  if (!(error instanceof ApiError)) console.error("Request failed:", error?.message || "unknown error");
  res.status(error instanceof ApiError ? error.status : 500).json({ error: error instanceof ApiError ? error.code : "internal_error" });
});

const port = Number(process.env.PORT || 3000);
const server = app.listen(port, "0.0.0.0", () => console.log(`PROXY iOS disponível na porta ${port}`));
function shutdown() {
  server.close(() => { try { db.close(); } catch { /* já fechado */ } process.exit(0); });
  setTimeout(() => process.exit(1), 8000).unref();
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
