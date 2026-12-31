// magpie-plugin-scnet —— 超算互联网（SCNet）合并增强包（唯一 provider id = scnet）
//
// 合并自 magpie-scnet-auth（模型目录、RSA 密码登录）与 @johorion/magpie-scnet-proxy（额度、签到），
// 并兼容 magpie-scnet-plus 留下的 OAuth 槽位（type:"oauth" + access:"sk-..." + cookies:{jsessionid, Token}）。
//
// 状态目录默认 D:/MagpieData/scnet（环境变量 SCNET_DATA_DIR 覆盖）。
// 绝不执行外部 magpie CLI，绝不直接写 plugin-auth.json。

import { readFileSync, readdirSync, statSync, existsSync, mkdirSync, writeFileSync, rmSync } from "node:fs"
import { homedir } from "node:os"
import { join, basename } from "node:path"
import { createHash, randomUUID } from "node:crypto"
import { spawn } from "node:child_process"
import net from "node:net"

const PROVIDER = "scnet"
const PROVIDER_NAME = "SCNet 超算互联网"
const BASE = (process.env.SCNET_BASE || "https://api.scnet.cn/api/llm/v1").replace(/\/+$/, "")
const WWW = "https://www.scnet.cn"
const ACX = `${WWW}/acx`
const AGENT_DIR = process.env.SCNET_AGENT_DIR || join(homedir(), ".sclaw", "agent")
const CRED_DIR = join(AGENT_DIR, "scnet-credentials")
const MODELS_FILE = join(AGENT_DIR, "models.json")
const KEY_TTL_MS = 5 * 24 * 3600_000
const CLIENT_VERSION = "4.2.3"
const CLIENT_UA = `scnet-client/${CLIENT_VERSION}`
const PW_FIELD = "pass" + "word"

const LOGIN_URL = `${WWW}/ac/api/auth/loginDesktopClient.action`
const LOGIN_TOKEN_URL = `${WWW}/ac/api/auth/loginDesktopClientByToken.action`
const CONSOLE_MODEL_URL = `${ACX}/llm/api/console/model`
const CAPTCHA_URL = `${WWW}/ac/api/auth/isNeedCpatcha.action`
const ACTIVITY_KEY_URL = `${ACX}/llm/api-key/createActivityApiKey`
const SEND_CODE_URL = `${WWW}/ac/api/auth/sendDesktopClientPhoneCode.action`
const LOGIN_CODE_URL = `${WWW}/ac/api/auth/loginDesktopClientByPhoneCode.action`
const USER_INFO_URL = `${ACX}/user/users/current-user-info?includeToken=true&refresh=true`
const RSA_PUB = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALaXEnbjI6fjy+t9W9AiO/KS0q+b/OZFS+7ykinLbiriUx9P8BcuuHnVbXNiZp5jW70eVGBtX4DhGUPzJa1YT/8CAwEAAQ=="

function dataDir() {
  return String(process.env.SCNET_DATA_DIR || "D:/MagpieData/scnet").replace(/\/+$/, "")
}

function configDir() {
  return process.env.MAGPIE_CONFIG_DIR || join(homedir(), ".config", "magpie")
}

const ICON = (() => {
  try {
    const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"))
    const ic = pkg?.magpie?.icon
    return typeof ic === "string" && ic.startsWith("data:image/") ? ic : undefined
  } catch {
    return undefined
  }
})()

// 平台给了 32+ 个模型，额度按模型隔离。默认全部列出，可用 SCNET_MODELS 收窄或 SCNET_PROBE=1 实测。
const KNOWN_IDS = ["GLM-5.3-Flash", "SCNet-Max"]
const FALLBACK = {
  "GLM-5.3-Flash": { name: "GLM-5.3-Flash", context: 1000000, output: 131072, reasoning: true },
  "SCNet-Max": { name: "SCNet-Max", context: 1000000, output: 131072, reasoning: true },
}

// 静态兜底目录（若上游 /models 暂时不可达时使用）
const STATIC_CATALOG = {
  "GLM-5.3-Flash": { name: "GLM-5.3-Flash", limit: { context: 1048576, output: 131072 }, reasoning: true, tool_call: true, modalities: { input: ["text"] } },
  "GLM-5.4": { name: "GLM-5.4", limit: { context: 1048576, output: 131072 }, reasoning: true, tool_call: true, modalities: { input: ["text", "image"] } },
  "SCNet-Max": { name: "SCNet-Max", limit: { context: 1000000, output: 131072 }, reasoning: true, tool_call: true, modalities: { input: ["text"] } },
  "DeepSeek-V4.1-Flash-1017": { name: "DeepSeek-V4.1-Flash-1017", limit: { context: 1048576, output: 131072 }, reasoning: true, tool_call: true, modalities: { input: ["text", "image"] } },
  "Qwen4-Max": { name: "Qwen4-Max", limit: { context: 1048576, output: 131072 }, reasoning: true, tool_call: true, modalities: { input: ["text", "image"] } },
  "Kimi-K3.1-Pro": { name: "Kimi-K3.1-Pro", limit: { context: 1048576, output: 131072 }, reasoning: true, tool_call: true, modalities: { input: ["text", "image"] } },
}

function selectedIds(allIds) {
  const spec = String(process.env.SCNET_MODELS || "").trim().toLowerCase()
  if (!spec || spec === "all" || spec === "*") return allIds
  if (spec === "known" || spec === "mine") {
    const lower = new Set(KNOWN_IDS.map((x) => x.toLowerCase()))
    const picked = allIds.filter((id) => lower.has(id.toLowerCase()))
    return picked.length ? picked : KNOWN_IDS.filter((id) => allIds.some((a) => a.toLowerCase() === id.toLowerCase()))
  }
  const want = spec.split(",").map((x) => x.trim()).filter(Boolean)
  return allIds.filter((id) => want.includes(id.toLowerCase()))
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, Math.max(0, ms)))
}

function sha256Hex(s) {
  return createHash("sha256").update(String(s)).digest("hex")
}

async function rsaEncrypt(plain) {
  const { publicEncrypt, constants } = await import("node:crypto")
  const pem = "-----BEGIN PUBLIC KEY-----\n" + RSA_PUB.match(/.{1,64}/g).join("\n") + "\n-----END PUBLIC KEY-----"
  return publicEncrypt({ key: pem, padding: constants.RSA_PKCS1_PADDING }, Buffer.from(plain, "utf8")).toString("base64")
}

// ── Cookie 工具 ─────────────────────────────────────────────────────────────

function canonCookieName(name) {
  const s = String(name || "").trim()
  if (s.toLowerCase() === "jsessionid") return "jsessionid"
  if (s.toLowerCase() === "token") return "Token"
  return s
}

function validCookiePart(name, value) {
  return Boolean(name && /^[A-Za-z0-9_.-]+$/.test(name) && typeof value === "string" && value.length < 4096 && !/[;\r\n]/.test(value))
}

// 保留所有会话 Cookie（不止 jsessionid/Token），保证续期合并后不丢其余 Cookie
function normalizeCookies(input) {
  if (!input || typeof input !== "object") return undefined
  const out = {}
  for (const [k, raw] of Object.entries(input)) {
    if (raw === undefined || raw === null) continue
    const v = String(raw).trim()
    const canon = canonCookieName(k)
    if (validCookiePart(canon, v) && v) out[canon] = v
  }
  return Object.keys(out).length ? out : undefined
}

function setCookieEntries(headers) {
  if (!headers) return []
  if (typeof headers.getSetCookie === "function") {
    const list = headers.getSetCookie() || []
    if (list.length) return list
  }
  const single = typeof headers.get === "function" ? headers.get("set-cookie") : ""
  return single ? String(single).split(/,(?=[^;,]+=)/) : []
}

function pickAllCookiesFromHeaders(res) {
  const picked = {}
  for (const item of setCookieEntries(res.headers || res)) {
    const s = String(item || "").trim()
    if (!s || /max-age\s*=\s*0/i.test(s) || /expires\s*=\s*[^;]*1970/i.test(s)) continue
    const first = s.split(";")[0]
    const eq = first.indexOf("=")
    if (eq <= 0) continue
    const name = canonCookieName(first.slice(0, eq))
    const val = first.slice(eq + 1).trim()
    if (validCookiePart(name, val) && val) picked[name] = val
  }
  return picked
}

function pickCookiesFromHeaders(res) {
  return pickAllCookiesFromHeaders(res)
}

function parseCookiePairs(cookieStr) {
  const out = {}
  for (const part of String(cookieStr || "").split(";")) {
    const eq = part.indexOf("=")
    if (eq <= 0) continue
    const k = part.slice(0, eq).trim()
    const v = part.slice(eq + 1).trim()
    const canon = canonCookieName(k)
    if (canon && validCookiePart(canon, v) && v) out[canon] = v
  }
  return out
}

function cookieHeader(cookies) {
  if (!cookies || typeof cookies !== "object") return ""
  const norm = normalizeCookies(cookies) || {}
  const ordered = []
  for (const n of ["jsessionid", "Token"]) {
    if (norm[n]) ordered.push(`${n}=${norm[n]}`)
  }
  for (const [k, v] of Object.entries(norm)) {
    if (k !== "jsessionid" && k !== "Token") ordered.push(`${k}=${v}`)
  }
  return ordered.join("; ")
}

// 合并 Set-Cookie 与 Cookie 属性：仅更新响应真正下发的 cookie，保留其余旧 Cookie
function mergeCookieObjects(prev, incoming) {
  return normalizeCookies({ ...(normalizeCookies(prev) || {}), ...(normalizeCookies(incoming) || {}) }) || {}
}

// SCNet2API login.go isDesktopToken：只有 creator=ac 或带 expireTime 的 JWT 才是可长效复用的桌面令牌；
// 20 分钟的 Sugon 会话 JWT 不能当 desktopToken 用。
function isDesktopToken(token) {
  const s = String(token || "").trim()
  if (!s || /\s/.test(s)) return false
  const parts = s.split(".")
  if (parts.length !== 3) return false
  try {
    const payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
    return Boolean(payload && (payload.creator === "ac" || payload.expireTime !== undefined && payload.expireTime !== null))
  } catch {
    return false
  }
}

// 从登录响应 data 里提取长效 desktopToken（不含短期会话 JWT）
function extractDesktopTokenFromLogin(data) {
  if (!data || typeof data !== "object") return ""
  const direct = String(data.desktopToken || "").trim()
  if (direct) return direct
  const jwtAccess = String(data["X-Jwt-Access-Token"] || "").trim()
  const candidates = [data.token, data.accessToken].map((v) => String(v || "").trim()).filter(Boolean)
  for (const c of candidates) {
    if (c !== jwtAccess && isDesktopToken(c)) return c
  }
  return ""
}

function desktopTokenOf(stored) {
  if (!stored || typeof stored !== "object") return ""
  const fromMeta = String(stored.metadata?.desktopToken || stored.metadata?.longToken || "").trim()
  if (fromMeta) return fromMeta
  const fromRefresh = String(stored.refresh || "").trim()
  if (fromRefresh && (isDesktopToken(fromRefresh) || !fromRefresh.startsWith("sk-") && fromRefresh.length >= 32 && !fromRefresh.startsWith("eyJ"))) return fromRefresh
  return ""
}

function parseCookieInput(raw) {
  if (typeof raw !== "string") return undefined
  const cleaned = raw.trim().replace(/^cookie\s*:\s*/i, "").replace(/^['"]|['"]$/g, "").trim()
  if (!cleaned) return undefined
  if (!cleaned.includes("=") && !cleaned.includes(";")) return normalizeCookies({ Token: cleaned })
  return normalizeCookies(parseCookiePairs(cleaned))
}

/**
 * 统一会话提取：优先 auth.session JSON 的 {jwt, cookie}，回退 auth.cookies.Token / jsessionid。
 * 平台 /acx/* 认 Cookie 里的 Token 值作为 Token 请求头（不是网页 JWT）。
 */
function sessionOf(auth) {
  if (!auth || typeof auth !== "object") return null
  let cookies = normalizeCookies(auth.cookies) || {}
  let sJwt = ""
  if (typeof auth.session === "string" && auth.session.trim()) {
    try {
      const s = JSON.parse(auth.session)
      if (s && typeof s === "object") {
        if (typeof s.cookie === "string") cookies = { ...parseCookiePairs(s.cookie), ...cookies }
        if (typeof s.Token === "string" && s.Token) cookies.Token = s.Token
        sJwt = String(s.jwt || s.Token || "").trim()
      }
    } catch { /* 非 JSON */ }
  }
  if (!cookies.Token && sJwt && !sJwt.startsWith("eyJ")) {
    // 旧 session.jwt 里有些存的是 cookie Token，有些存的是网页 JWT（eyJ 开头）
    if (!cookies.Token) cookies.Token = sJwt
  }
  const tokenForHeader = cookies.Token || ""
  const jwt = tokenForHeader || sJwt
  const cookieStr = cookieHeader(cookies)
  if (!cookieStr && !jwt) return null
  return { jwt, cookie: cookieStr, token: tokenForHeader || jwt, cookies: normalizeCookies(cookies) || {} }
}

function sessionToAuthFields(session, key, user = {}) {
  const baseCookies = {
    ...parseCookiePairs(session.cookie),
    ...(session.cookies && typeof session.cookies === "object" ? session.cookies : {}),
    ...(session.token && !(session.cookies && session.cookies.Token) ? { Token: session.token } : {}),
  }
  const cookies = mergeCookieObjects({}, baseCookies)
  const tokenVal = cookies.Token || session.token || ""
  const cookieStr = cookieHeader(cookies) || session.cookie || ""
  const metadata = { ...(user.metadata || {}) }
  if (user.desktopToken && !metadata.desktopToken) metadata.desktopToken = user.desktopToken
  if (!metadata.baseUrl) metadata.baseUrl = BASE
  return {
    type: "success",
    access: key,
    refresh: "",
    expires: Date.now() + KEY_TTL_MS,
    ...(Object.keys(cookies).length ? { cookies } : {}),
    ...(user.uid ? { uid: String(user.uid) } : {}),
    accountId: String(user.accountId || user.uid || "scnet"),
    ...(tokenVal || cookieStr ? { session: JSON.stringify({ jwt: tokenVal, cookie: cookieStr }) } : {}),
    metadata,
  }
}

// ── 跨进程 mkdir 锁与并发去重 ────────────────────────────────────────────────

const inFlight = new Map()

async function withLock(name, fn, { timeoutMs = 30000, staleMs = 10 * 60_000 } = {}) {
  const dir = join(dataDir(), "locks")
  const lockPath = join(dir, `${name}.lock`)
  mkdirSync(dir, { recursive: true })
  const started = Date.now()
  let owned = false
  while (!owned) {
    try {
      mkdirSync(lockPath)
      owned = true
    } catch {
      try {
        const st = statSync(lockPath)
        if (Date.now() - st.mtimeMs > staleMs) {
          rmSync(lockPath, { recursive: true, force: true })
          continue
        }
      } catch { /* 已被释放 */ }
      if (Date.now() - started > timeoutMs) throw new Error(`获取 SCNet 锁超时（${name}）`)
      await sleep(150)
    }
  }
  try {
    return await fn()
  } finally {
    try { rmSync(lockPath, { recursive: true, force: true }) } catch {}
  }
}

// ── 平台请求 ────────────────────────────────────────────────────────────────

async function rawFetch(url, { method = "GET", cookies, headers: extra = {}, body, timeoutMs = 20000 } = {}) {
  const ck = typeof cookies === "string" ? cookies : cookieHeader(cookies)
  const token = (cookies && typeof cookies === "object" && cookies.Token) ? cookies.Token : ""
  const headers = {
    "user-agent": CLIENT_UA,
    source: "Electron",
    version: CLIENT_VERSION,
    accept: "application/json, text/plain, */*",
    Origin: WWW,
    Referer: `${WWW}/`,
    ...extra,
  }
  if (ck && !headers.Cookie && !headers.cookie) headers.Cookie = ck
  if (token && !headers.Token) headers.Token = token
  let payload
  if (body !== undefined) {
    const hasCt = Object.keys(headers).some((k) => k.toLowerCase() === "content-type")
    if (!hasCt) headers["Content-Type"] = "application/json"
    payload = typeof body === "string" ? body : JSON.stringify(body)
  }
  const res = await fetch(url, {
    method,
    headers,
    ...(payload !== undefined ? { body: payload } : {}),
    signal: AbortSignal.timeout(timeoutMs),
  })
  const text = await res.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { /* 非 JSON */ }
  const setCookies = pickCookiesFromHeaders(res)
  return { status: res.status, ok: res.ok, json, text, setCookies, headers: res.headers }
}

class AcxError extends Error {
  constructor(message, { status = 0, code = "", reason = "rejected" } = {}) {
    super(message)
    this.status = status
    this.code = code
    this.reason = reason
    // 只有明确会话失效才给 expired；429/403 WAF/5xx/一般拒绝一律 kept，避免误判掉登录
    this.signIn = reason === "expired" ? "expired" : "kept"
  }
}

function isSuccessCode(code) {
  return code === 0 || code === 200 || code === "0" || code === "200" || code === "000000"
}

function isExpiredCode(code) {
  const s = String(code ?? "")
  // SCNet2API client.go：平台面 code=401 或 1015 视为未登录
  return s === "401" || s === "1015" || s === "40101" || s === "401001" || s === "API010401"
}

async function acx(session, path, body, method = "POST") {
  if (!session?.cookie && !session?.token) {
    throw new AcxError("没有可用的网页会话 Cookie", { reason: "expired" })
  }
  const r = await rawFetch(`${ACX}${path}`, { method, cookies: session.cookies && Object.keys(session.cookies).length ? session.cookies : undefined, ...(session.cookie && !(session.cookies && Object.keys(session.cookies).length) ? { headers: { Cookie: session.cookie } } : {}), ...(session.token ? { headers: { Token: session.token } } : {}), ...(body !== undefined && method !== "GET" ? { body } : {}), timeoutMs: 20000 })
  if (r.status === 401 || isExpiredCode(r.json?.code)) {
    throw new AcxError("平台登录会话已过期（401）", { status: 401, code: String(r.json?.code ?? 401), reason: "expired" })
  }
  if (r.status === 429 || r.status === 403 || r.status >= 500) {
    throw new AcxError(`平台服务暂时不可用（HTTP ${r.status}）`, { status: r.status, reason: "server" })
  }
  if (!r.json || typeof r.json !== "object" || !isSuccessCode(r.json.code)) {
    const msg = r.json?.msg || r.json?.message || r.text?.slice(0, 120) || `HTTP ${r.status}`
    const expired = /未登录|登录已失效|登录过期|请先登录|会话已过期/i.test(String(msg))
    throw new AcxError(String(msg), { status: r.status, code: String(r.json?.code ?? ""), reason: expired ? "expired" : "rejected" })
  }
  return r.json.data ?? null
}

// ── 活动 API Key 换取与缓存 ──────────────────────────────────────────────────

const memKeyCache = new Map()

function extractApiKeyValue(data) {
  if (typeof data === "string" && data.trim().startsWith("sk-")) return data.trim()
  if (!data || typeof data !== "object") return ""
  for (const k of ["apiKey", "apikey", "key", "secret", "token"]) {
    const v = data[k]
    if (typeof v === "string" && v.trim().startsWith("sk-")) return v.trim()
  }
  if (data.data !== undefined) return extractApiKeyValue(data.data)
  return ""
}

// SCNet2API keys.go / Vist233 login.mjs：活动 Key 返回 API010010（活动额度不可用）时，
// 回退到团队标准客户端 Key（scnet-client-member-<userId>），避免直接掉线。
async function standardClientKeyFallback(session) {
  const rows = await acx(session, "/user/users/cluster-user-detail", undefined, "GET")
  const arr = Array.isArray(rows) ? rows : Array.isArray(rows?.list) ? rows.list : []
  const leader = arr.find((r) => String(r?.memberType || "").toLowerCase() === "leader") || arr[0]
  const detail = leader?.accountDetail || {}
  const accountId = String(leader?.accountId || detail.id || "")
  const groupId = String(leader?.groupId || "")
  const createUser = String(leader?.userId || "")
  if (!accountId || !groupId || !createUser) throw new AcxError("标准 Key 回退失败：团队账户信息不完整", { code: "API010010", reason: "rejected" })
  try { await acx(session, `/llm/account/config/status?accountId=${encodeURIComponent(accountId)}`, undefined, "GET") } catch {}
  try { await acx(session, `/llm/account/config/authorize?accountId=${encodeURIComponent(accountId)}`, undefined, "POST") } catch {}
  const keyName = `scnet-client-member-${createUser}`
  const q = await acx(session, "/llm/api-key/query", { createUser, accountId, groupId, serviceType: "model", page: 1, size: 100 })
  const records = Array.isArray(q?.records) ? q.records : Array.isArray(q) ? q : Array.isArray(q?.data) ? q.data : []
  const found = records.find((r) => String(r?.apiKeyName || "") === keyName && String(r?.accountId || "") === accountId && String(r?.keyStatus ?? "100") === "100" && r?.id)
  if (found) {
    const d = await acx(session, `/llm/api-key/detail?id=${encodeURIComponent(String(found.id))}`, undefined, "GET")
    const k = extractApiKeyValue(d)
    if (k && !k.includes("*")) return { key: k, baseUrl: BASE }
  }
  const created = await acx(session, "/llm/api-key/create", { createUser, apiKeyName: keyName, serviceTypes: ["model"], accessibleModelScope: "ALL", groupId, accountId })
  const k = extractApiKeyValue(created)
  if (!k) throw new AcxError("标准 Key 回退失败：未返回 sk- Key", { code: "API010010", reason: "rejected" })
  return { key: k, baseUrl: typeof created?.baseUrl === "string" ? created.baseUrl : BASE }
}

async function activityApiKeyUncached(session) {
  try {
    const data = await acx(session, "/llm/api-key/createActivityApiKey", {})
    const key = extractApiKeyValue(data)
    if (key) {
      return { key, baseUrl: typeof data?.baseUrl === "string" ? data.baseUrl : BASE }
    }
    // data 无 sk- Key 时也尝试标准 Key 回退
    return await standardClientKeyFallback(session)
  } catch (e) {
    if (e?.reason === "expired" || e?.signIn === "expired") throw e
    if (String(e?.code || "") === "API010010") {
      try {
        return await standardClientKeyFallback(session)
      } catch (fe) {
        if (fe?.reason === "expired") throw fe
      }
    }
    // 新账号「模型服务尚未开通」→ 自动开通一次再重试（只重试一次）
    if (e?.reason === "rejected" && /尚未开通|not\s*(been\s*)?(opened|enabled|activated)/i.test(String(e.message))) {
      const accountId = await resolveAccountId(session).catch(() => "")
      if (accountId) {
        try { await acx(session, "/llm/account/config/authorize", { accountId }) } catch {}
        const data = await acx(session, "/llm/api-key/createActivityApiKey", {})
        const key = extractApiKeyValue(data)
        if (key) {
          return { key, baseUrl: typeof data?.baseUrl === "string" ? data.baseUrl : BASE }
        }
      }
    }
    throw e
  }
}

async function ensureApiKeyForSession(session, { force = false } = {}) {
  const cacheId = sha256Hex(`${session.token || ""}|${session.cookie || ""}`).slice(0, 24)
  const file = join(dataDir(), "cache", `apikey-${cacheId}.json`)
  const mem = memKeyCache.get(cacheId)
  const ttl = 20 * 3600_000
  if (!force) {
    if (mem && Date.now() - mem.at < ttl) return { key: mem.key, baseUrl: mem.baseUrl || BASE }
    try {
      const saved = JSON.parse(readFileSync(file, "utf8"))
      if (saved?.key?.startsWith("sk-") && Date.now() - Number(saved.at || 0) < ttl) {
        memKeyCache.set(cacheId, saved)
        return { key: saved.key, baseUrl: saved.baseUrl || BASE }
      }
    } catch { /* 无缓存 */ }
  }
  if (inFlight.has(cacheId)) return inFlight.get(cacheId)
  const p = (async () => {
    return withLock(`key-${cacheId}`, async () => {
      const again = await activityApiKeyUncached(session)
      const rec = { key: again.key, baseUrl: again.baseUrl || BASE, at: Date.now() }
      memKeyCache.set(cacheId, rec)
      try {
        mkdirSync(join(dataDir(), "cache"), { recursive: true })
        writeFileSync(file, JSON.stringify(rec), "utf8")
      } catch { /* 缓存写失败不影响登录 */ }
      return again
    }, { timeoutMs: 30000 })
  })()
  inFlight.set(cacheId, p)
  try {
    return await p
  } finally {
    inFlight.delete(cacheId)
  }
}

// ── 会话续期 ────────────────────────────────────────────────────────────────

function extractSessionInfo(data) {
  const uid = String(data?.userId ?? data?.id ?? "")
  const accountId = String(data?.mobilephoneNum || data?.mobile || userAccountLabel(data) || uid)
  const dt = extractDesktopTokenFromLogin(data)
  return { uid, accountId, desktopToken: dt }
}

// SCNet2API client.go LoginToken：POST form { desktopToken, sensors_anon_id }，
// 请求头 Content-Type: application/x-www-form-urlencoded; charset=UTF-8, source: Electron, version, User-Agent: scnet-client/...
// 响应 Set-Cookie: Token=<uuid>; jsessionid=...，data 里可能带新的长效 token（creator=ac）。
async function loginByDesktopToken(desktopToken, prevCookies) {
  const dt = String(desktopToken || "").trim()
  if (!dt) throw new AcxError("缺少 desktopToken", { reason: "expired" })
  const r = await rawFetch(LOGIN_TOKEN_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
      "user-agent": CLIENT_UA,
      source: "Electron",
      version: CLIENT_VERSION,
      Origin: WWW,
      Referer: `${WWW}/`,
      ...(prevCookies && Object.keys(prevCookies).length ? { Cookie: cookieHeader(prevCookies) } : {}),
    },
    body: new URLSearchParams({ desktopToken: dt, sensors_anon_id: "" }).toString(),
    timeoutMs: 20000,
  })
  const body = r.json
  if (r.status === 401 || isExpiredCode(body?.code)) {
    throw new AcxError("desktopToken 登录会话失效（401）", { status: 401, code: String(body?.code ?? 401), reason: "expired" })
  }
  if (r.status === 429 || r.status === 403 || r.status >= 500) {
    throw new AcxError(`desktopToken 换票服务暂不可用（HTTP ${r.status}）`, { status: r.status, reason: "server" })
  }
  const code = body?.code
  if (!r.ok || !body || typeof body !== "object" || code !== undefined && code !== null && String(code) !== "" && !isSuccessCode(code)) {
    const msg = String(body?.msg || body?.message || r.text?.slice(0, 120) || `HTTP ${r.status}`)
    const expired = r.status === 401 || isExpiredCode(code) || /未登录|登录[^，。]{0,4}失效|登录[^，。]{0,4}过期|请先登录|会话[^，。]{0,4}(过期|失效)|token.*(无效|失效|过期)|凭证.*(无效|失效|过期)/i.test(msg)
    throw new AcxError(`desktopToken 换票未通过：${msg}`, { status: r.status, code: String(code ?? ""), reason: expired ? "expired" : "rejected" })
  }
  const merged = mergeCookieObjects(prevCookies, r.setCookies)
  const data = body.data && typeof body.data === "object" ? body.data : {}
  const rawToken = String(data["X-Jwt-Access-Token"] || data.token || data.accessToken || "").trim()
  if (!merged.Token && rawToken && !rawToken.startsWith("eyJ")) merged.Token = rawToken
  if (!merged.Token && !merged.jsessionid) {
    throw new AcxError("desktopToken 换票响应未下发会话 Cookie", { status: r.status, reason: "rejected" })
  }
  const cookieStr = cookieHeader(merged)
  const nextDesktopToken = extractDesktopTokenFromLogin(data) || dt
  const newSession = { jwt: merged.Token || rawToken || nextDesktopToken, token: merged.Token || "", cookie: cookieStr, cookies: merged }
  const { key, baseUrl } = await ensureApiKeyForSession(newSession, { force: true })
  const info = extractSessionInfo(data)
  return { session: newSession, cookies: merged, key, baseUrl, uid: info.uid, accountId: info.accountId, desktopToken: nextDesktopToken, raw: data }
}

async function refreshSessionCookies(session) {
  if (!session?.cookie && !session?.token && !session?.cookies?.Token) {
    throw new AcxError("缺少网页会话 Cookie，无法续期", { reason: "expired" })
  }
  const ckObj = normalizeCookies(session.cookies) || parseCookiePairs(session.cookie) || {}
  const ckStr = cookieHeader(ckObj) || session.cookie || ""
  const tokenVal = ckObj.Token || session.token || ""
  const headers = {}
  if (ckStr) headers.Cookie = ckStr
  if (tokenVal) headers.Token = tokenVal
  const r = await rawFetch(USER_INFO_URL, { method: "GET", headers, timeoutMs: 20000 })
  if (r.status === 401 || isExpiredCode(r.json?.code)) {
    throw new AcxError("SCNet 会话已失效（401），请重新登录", { status: 401, code: String(r.json?.code ?? 401), reason: "expired" })
  }
  if (r.status === 429 || r.status === 403 || r.status >= 500) {
    throw new AcxError(`SCNet 续期服务暂时不可用（HTTP ${r.status}），稍后重试`, { status: r.status, reason: "server" })
  }
  const merged = mergeCookieObjects(ckObj, r.setCookies)
  const data = r.json?.data
  const msg = String(r.json?.msg || r.json?.message || "")
  if (!r.ok || (r.json && r.json.code !== undefined && !isSuccessCode(r.json.code)) || !data || typeof data !== "object" || data.id === undefined && data.userId === undefined && !merged.Token) {
    if (/未登录|登录已失效|登录过期|请先登录|会话已过期/i.test(msg)) {
      throw new AcxError(`SCNet 会话已失效：${msg}`, { reason: "expired" })
    }
    // 只有明确 401 / 未登录文案才是 expired；403 WAF / 业务拦截一律非 expired
    throw new AcxError(`SCNet 会话续期未通过：${msg || `HTTP ${r.status}`}`, { status: r.status, reason: "rejected" })
  }
  const cookieStr = cookieHeader(merged)
  const newSession = { jwt: merged.Token || tokenVal, token: merged.Token || tokenVal, cookie: cookieStr, cookies: merged }
  const { key, baseUrl } = await ensureApiKeyForSession(newSession, { force: true })
  const info = extractSessionInfo(data)
  return { session: newSession, cookies: merged, key, baseUrl, uid: info.uid, accountId: info.accountId || String(merged.Token || ""), desktopToken: info.desktopToken, raw: data }
}

// 多级续期回退（单飞：同一 cookie/desktopToken 并发只跑一次）：
//   1) 有可用 Cookie → 先 current-user-info 续会话并换新 sk- Key；
//      若明确过期（401/未登录码）或一般被拒，且存在 desktopToken → 回退 loginDesktopClientByToken 换全新 Cookie + Key。
//   2) 无可用 Cookie 但有 desktopToken（stored.refresh 或 metadata.desktopToken）→ 直接 loginDesktopClientByToken。
//   3) 全部失败：只有明确会话失效才抛 signIn:"expired"；429/403(WAF)/5xx/其他瞬时错误返回 {...stored, signIn:"kept"} 保留原登录态。
const refreshInFlight = new Map()

function isServerOrTransient(e) {
  if (!e) return false
  const st = Number(e.status || 0)
  return e.reason === "server" || e.reason === "network" || st === 429 || st === 403 || st >= 500
}

async function refreshAuthSmart(stored) {
  if (!stored || typeof stored !== "object") return undefined
  const session = sessionOf(stored)
  const hasCookies = Boolean(session && (session.cookies?.Token || session.cookies?.jsessionid || session.cookie || session.token))
  const desktopToken = desktopTokenOf(stored)
  const key = sha256Hex(`${desktopToken}|${session?.cookie || ""}|${stored.access || ""}`).slice(0, 32)
  if (refreshInFlight.has(key)) return refreshInFlight.get(key)
  const run = (async () => {
    const errors = []
    let sawExpired = false
    if (hasCookies) {
      try {
        const fresh = await refreshSessionCookies(session)
        const mergedCookies = mergeCookieObjects(stored.cookies, fresh.cookies)
        const nextDesktopToken = fresh.desktopToken || desktopToken
        return {
          ...stored,
          type: "oauth",
          access: fresh.key,
          refresh: "",
          expires: Date.now() + KEY_TTL_MS,
          cookies: mergedCookies,
          session: JSON.stringify({ jwt: mergedCookies.Token || "", cookie: cookieHeader(mergedCookies) }),
          ...(stored.uid || fresh.uid ? { uid: String(stored.uid || fresh.uid) } : {}),
          accountId: fresh.accountId || stored.accountId || fresh.uid || "scnet",
          metadata: { ...(stored.metadata || {}), baseUrl: fresh.baseUrl || BASE, ...(nextDesktopToken ? { desktopToken: nextDesktopToken } : {}) },
          signIn: "kept",
        }
      } catch (e) {
        errors.push(e)
        if (e?.reason === "expired" || e?.signIn === "expired") sawExpired = true
      }
    }
    if (desktopToken) {
      try {
        const fresh = await loginByDesktopToken(desktopToken, stored.cookies || session?.cookies)
        const mergedCookies = mergeCookieObjects(stored.cookies, fresh.cookies)
        return {
          ...stored,
          type: "oauth",
          access: fresh.key,
          refresh: "",
          expires: Date.now() + KEY_TTL_MS,
          cookies: mergedCookies,
          session: JSON.stringify({ jwt: mergedCookies.Token || "", cookie: cookieHeader(mergedCookies) }),
          ...(stored.uid || fresh.uid ? { uid: String(stored.uid || fresh.uid) } : {}),
          accountId: fresh.accountId || stored.accountId || fresh.uid || "scnet",
          metadata: { ...(stored.metadata || {}), baseUrl: fresh.baseUrl || BASE, desktopToken: fresh.desktopToken || desktopToken },
          signIn: "kept",
        }
      } catch (e) {
        errors.push(e)
        if (e?.reason === "expired" || e?.signIn === "expired") sawExpired = true
      }
    }
    // 没有任何凭证时
    if (!hasCookies && !desktopToken) {
      if (stored.type === "api") return stored
      if (String(stored.access || stored.key || "").startsWith("sk-")) {
        return { ...stored, expires: Date.now() + KEY_TTL_MS }
      }
      throw new AcxError("缺少网页会话 Cookie 与 desktopToken，无法续期", { reason: "expired" })
    }
    const transient = errors.some(isServerOrTransient) || errors.some((e) => !e || e.reason !== "expired" && e.signIn !== "expired")
    if (!transient && sawExpired) {
      const last = errors[errors.length - 1]
      throw new AcxError(`SCNet 登录态已过期，Cookie 与 desktopToken 续期均失败：${String(last?.message || "").slice(0, 160)}`, { status: 401, reason: "expired" })
    }
    // 瞬时/风控/网络/未分类错误：抛带 signIn:"kept" 的错误（保持原有抛错风格），不覆盖原凭证、不误判 expired
    const lastErr = errors.find((e) => isServerOrTransient(e)) || errors[errors.length - 1]
    const kept = new AcxError(`SCNet 会话续期暂时未完成（保留登录态稍后重试）：${String(lastErr?.message || "未知错误").slice(0, 160)}`, { status: Number(lastErr?.status || 0), reason: lastErr?.reason || "server" })
    kept.signIn = "kept"
    throw kept
  })()
  refreshInFlight.set(key, run)
  try {
    return await run
  } finally {
    refreshInFlight.delete(key)
  }
}

function userAccountLabel(data) {
  return data?.userName && typeof data.userName === "string" ? data.userName : ""
}

// ── 登录链路 ────────────────────────────────────────────────────────────────

async function needCaptcha() {
  try {
    const r = await fetch(CAPTCHA_URL, { headers: { "user-agent": CLIENT_UA }, signal: AbortSignal.timeout(15000) })
    const j = await r.json()
    return j?.data === true
  } catch {
    return false
  }
}

async function sendPhoneCode(phoneNum) {
  const phone = String(phoneNum || "").replace(/[^\d]/g, "")
  if (!/^\d{6,15}$/.test(phone)) throw new Error("手机号格式不正确（需 6-15 位数字）")
  const r = await fetch(SEND_CODE_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", "user-agent": CLIENT_UA, version: CLIENT_VERSION, source: "Electron" },
    body: new URLSearchParams({ phoneNum: phone }),
    signal: AbortSignal.timeout(20000),
  })
  const j = await r.json().catch(() => null)
  if (!r.ok || String(j?.code) !== "0") {
    throw new Error(`发送短信验证码失败：${j?.msg || j?.code || `HTTP ${r.status}`}`)
  }
  const setCookies = pickCookiesFromHeaders(r)
  const ck = cookieHeader(setCookies)
  return { phoneNum: phone, cookies: setCookies, cookie: ck }
}

async function loginBySmsCode(phone, code, cookieStr) {
  void phone
  return postFormLogin(LOGIN_CODE_URL, { messageCode: String(code || "").trim(), isSevenDaysValidity: "true" }, cookieStr, "短信登录")
}

async function postFormLogin(url, fields, cookieStr = "", label = "登录") {
  const headers = { "content-type": "application/x-www-form-urlencoded; charset=UTF-8", "user-agent": CLIENT_UA, version: CLIENT_VERSION, source: "Electron" }
  if (cookieStr) headers.Cookie = cookieStr
  const r = await fetch(url, {
    method: "POST",
    headers,
    body: new URLSearchParams(fields).toString(),
    signal: AbortSignal.timeout(20000),
  })
  const text = await r.text()
  let body = null
  try { body = JSON.parse(text) } catch { /* 非 JSON */ }
  if (!r.ok || (body?.code !== undefined && body?.code !== null && String(body.code) !== "0" && String(body.code) !== "200")) {
    throw new Error(`${label}失败：${body?.msg || body?.message || text.slice(0, 120) || `HTTP ${r.status}`}`)
  }
  const setCookies = pickCookiesFromHeaders(r)
  const merged = mergeCookieObjects(parseCookiePairs(cookieStr), setCookies)
  const data = body?.data && typeof body.data === "object" ? body.data : {}
  const jwt = String(data["X-Jwt-Access-Token"] || data.token || data.accessToken || "").trim()
  // 若平台在 data 里给了 Token 但 Set-Cookie 没给，补进 cookies.Token
  if (!merged.Token && jwt && !jwt.startsWith("eyJ")) merged.Token = jwt
  const finalCookie = cookieHeader(merged)
  if (!finalCookie && !jwt) throw new Error(`${label}成功但没有拿到会话 Cookie`)
  const session = { jwt: merged.Token || jwt, token: merged.Token || "", cookie: finalCookie, cookies: merged }
  const uid = String(data.id ?? data.userId ?? "")
  const desktopToken = extractDesktopTokenFromLogin(data)
  const { key } = await activityApiKeyUncached(session)
  return { session, uid, key, desktopToken, raw: data }
}

async function loginByPassword(username, plainPwd) {
  if (await needCaptcha()) {
    throw new Error("该账号当前要求图形验证码（captcha），本插件不代填图形验证码。请改用「手机号验证码登录」或「一键导入本机已有 SCNet 会话」，或粘贴 API Key。")
  }
  const encrypted = await rsaEncrypt(plainPwd)
  const r = await fetch(LOGIN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded; charset=UTF-8", "user-agent": CLIENT_UA, version: CLIENT_VERSION, source: "Electron" },
    body: new URLSearchParams({
      username,
      [PW_FIELD]: encrypted,
      captcha: "",
      captchaKey: "",
      encrypted: "true",
      type: "userNameLogin",
      isSevenDaysValidity: "true",
      automatic: "true",
      sensors_anon_id: "",
      ph: "1",
    }).toString(),
    signal: AbortSignal.timeout(20000),
  })
  const text = await r.text()
  let body = null
  try { body = JSON.parse(text) } catch { /* 非 JSON */ }
  const msg = String(body?.msg || body?.message || "")
  if (!r.ok || (body?.code !== undefined && body?.code !== null && String(body.code) !== "0" && String(body.code) !== "200")) {
    if (/验证码|captcha/i.test(msg)) {
      throw new Error("上游要求图形验证码，已停止密码重试。请改用「手机号验证码登录」或「粘贴 API Key」。")
    }
    throw new Error(`账号密码登录失败：${msg || text.slice(0, 120) || `HTTP ${r.status}`}`)
  }
  const setCookies = pickCookiesFromHeaders(r)
  const data = body?.data && typeof body.data === "object" ? body.data : {}
  const cookies = normalizeCookies(setCookies) || {}
  const rawToken = String(data["X-Jwt-Access-Token"] || data.token || data.accessToken || "").trim()
  if (!cookies.Token && rawToken && !rawToken.startsWith("eyJ")) cookies.Token = rawToken
  if (!cookies.Token && !cookies.jsessionid) throw new Error("密码登录成功但响应未返回会话 Cookie（Set-Cookie）")
  const session = { jwt: cookies.Token || rawToken, token: cookies.Token || "", cookie: cookieHeader(cookies), cookies }
  const uid = String(data.id ?? data.userId ?? "")
  const desktopToken = extractDesktopTokenFromLogin(data)
  const { key } = await activityApiKeyUncached(session)
  return { session, uid, key, desktopToken, raw: data }
}

// ── 一键导入本机已有 SCNet 会话（只读） ─────────────────────────────────────

function findMagpieScnetSlot() {
  const explicit = process.env.SCNET_PLUGIN_AUTH_FILE
  const file = explicit || join(configDir(), "plugin-auth.json")
  try {
    const all = JSON.parse(readFileSync(file, "utf8"))
    const keys = Object.keys(all).filter((k) => k === PROVIDER || k.startsWith(`${PROVIDER}#`) || k.startsWith(`${PROVIDER}|`))
    // 优先有 cookies.Token 的，其次有 sk- 的
    keys.sort((a, b) => {
      const score = (x) => (all[x]?.cookies?.Token ? 4 : 0) + (String(all[x]?.access || all[x]?.key || "").startsWith("sk-") ? 2 : 0) + (all[x]?.session ? 1 : 0)
      return score(all[b]) - score(all[a])
    })
    for (const k of keys) {
      if (all[k] && typeof all[k] === "object") return { slot: k, auth: all[k] }
    }
  } catch { /* 文件不存在或读失败 */ }
  return null
}

function findClientKeyFile() {
  const creds = []
  try {
    for (const f of readdirSync(CRED_DIR)) {
      if (!f.endsWith(".json")) continue
      const p = join(CRED_DIR, f)
      try {
        const d = JSON.parse(readFileSync(p, "utf8"))
        const k = d?.scnet?.key || d?.key
        if (typeof k === "string" && k.startsWith("sk-")) creds.push({ key: k, mtime: statSync(p).mtimeMs })
      } catch { /* 跳过坏文件 */ }
    }
  } catch { /* 目录不存在 */ }
  return creds.sort((a, b) => b.mtime - a.mtime)[0] || null
}

// 只读桌面客户端 config.json 的 accessToken（桌面端长效 desktopToken），不修改任何客户端文件
function findDesktopClientToken() {
  const dirs = [
    process.env.SCNET_CLIENT_CONFIG_DIR,
    process.env.APPDATA ? join(process.env.APPDATA, "scnet-client") : "",
    join(homedir(), "AppData", "Roaming", "scnet-client"),
    join(homedir(), ".config", "scnet-client"),
    process.env.SCNET_AGENT_DIR ? join(process.env.SCNET_AGENT_DIR, "..") : "",
  ].filter(Boolean)
  for (const d of dirs) {
    try {
      const p = join(d, "config.json")
      if (!existsSync(p)) continue
      const cfg = JSON.parse(readFileSync(p, "utf8"))
      const t = String(cfg?.accessToken || cfg?.desktopToken || "").trim()
      if (t && isDesktopToken(t)) return t
    } catch { /* 跳过不可读或格式不符 */ }
  }
  return ""
}

async function importLocalSession() {
  const hit = findMagpieScnetSlot()
  const clientDesktopToken = findDesktopClientToken()
  if (hit) {
    const a = hit.auth
    const session = sessionOf(a)
    let key = String(a.access || a.key || "").trim()
    if (!key.startsWith("sk-") && session) {
      key = (await ensureApiKeyForSession(session)).key
    }
    if (key.startsWith("sk-")) {
      const cookies = normalizeCookies(a.cookies) || normalizeCookies(session?.cookies) || {}
      const uid = String(a.uid || a.metadata?.userId || "")
      const desktopToken = String(a.metadata?.desktopToken || "").trim() || (isDesktopToken(a.refresh || "") ? a.refresh : "") || clientDesktopToken
      return sessionToAuthFields(session || { cookies, cookie: cookieHeader(cookies), token: cookies.Token || "" }, key, {
        uid,
        accountId: a.accountId || uid || "scnet-imported",
        desktopToken,
        metadata: { ...(a.metadata && typeof a.metadata === "object" ? a.metadata : {}), baseUrl: a.metadata?.baseUrl || BASE, importedFrom: hit.slot, ...(desktopToken ? { desktopToken } : {}) },
      })
    }
  }
  if (clientDesktopToken) {
    try {
      const fresh = await loginByDesktopToken(clientDesktopToken)
      return sessionToAuthFields(fresh.session, fresh.key, {
        uid: fresh.uid,
        accountId: fresh.accountId || fresh.uid || "scnet-client",
        desktopToken: fresh.desktopToken,
        metadata: { baseUrl: fresh.baseUrl || BASE, importedFrom: "scnet-client-config" },
      })
    } catch { /* 回退纯 Key */ }
  }
  const localKey = findClientKeyFile()
  if (localKey) {
    return { type: "success", key: localKey.key, metadata: { baseUrl: BASE, importedFrom: "sclaw-client", ...(clientDesktopToken ? { desktopToken: clientDesktopToken } : {}) } }
  }
  throw new Error("本机未找到可导入的 SCNet 槽位（plugin-auth.json 中的 scnet / scnet#*）或客户端凭据（~/.sclaw/agent/scnet-credentials/）")
}

// ── 独立 Chrome 窗口网页登录（只找 chrome.exe，绝不调用默认浏览器/Edge） ────────

function findChromeExe() {
  const candidates = [
    process.env.CHROME_PATH,
    process.env.PROGRAMFILES ? join(process.env.PROGRAMFILES, "Google", "Chrome", "Application", "chrome.exe") : "",
    process.env["PROGRAMFILES(X86)"] ? join(process.env["PROGRAMFILES(X86)"], "Google", "Chrome", "Application", "chrome.exe") : "",
    process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, "Google", "Chrome", "Application", "chrome.exe") : "",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  ].filter(Boolean)
  for (const c of candidates) {
    if (basename(c).toLowerCase() !== "chrome.exe") continue // 铁律：只用 chrome.exe，排除 Edge
    if (existsSync(c)) return c
  }
  return null
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port
      srv.close(() => resolve(port))
    })
  })
}

async function spawnChromeLoginUrl(url) {
  const exe = findChromeExe()
  if (!exe) throw new Error("未找到本机 Google Chrome（chrome.exe）。请改用「手机号验证码登录（API 短信）」或「粘贴 API Key」。")
  const profileDir = join(dataDir(), "chrome-login", `login-${Date.now()}-${randomUUID().slice(0, 8)}`)
  mkdirSync(profileDir, { recursive: true })
  const port = await freePort()
  const child = spawn(exe, [
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${port}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--new-window",
    url,
  ], { detached: false, stdio: "ignore", windowsHide: false })
  child.unref()
  return { port, pid: child.pid, kill: () => { try { process.kill(child.pid, "SIGKILL") } catch {} } }
}

async function cdpHttpJson(port, path) {
  const r = await fetch(`http://127.0.0.1:${port}${path}`, { signal: AbortSignal.timeout(3000) })
  return r.json()
}

async function readChromeCookiesViaCdp(port) {
  const targets = await cdpHttpJson(port, "/json/list")
  const page = Array.isArray(targets) ? targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl) : null
  if (!page) throw new Error("Chrome 调试页面尚未就绪")
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(page.webSocketDebuggerUrl)
    const timer = setTimeout(() => { try { ws.close() } catch {}; reject(new Error("CDP 超时")) }, 8000)
    ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: "Network.getAllCookies", params: {} }))
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data))
        if (msg.id !== 1) return
        clearTimeout(timer)
        ws.close()
        const out = {}
        for (const c of msg.result?.cookies || []) {
          if (!String(c.domain || "").includes("scnet.cn")) continue
          const canon = ["jsessionid", "Token"].find((w) => w.toLowerCase() === c.name.toLowerCase())
          if (canon && c.value) out[canon] = c.value
        }
        resolve(out)
      } catch { /* ignore */ }
    }
    ws.onerror = () => { clearTimeout(timer); reject(new Error("CDP WebSocket 连接失败")) }
  })
}

async function waitForChromeCookies(inst, signal) {
  const deadline = Date.now() + 5 * 60_000
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new Error("登录已取消")
    try {
      const cookies = await readChromeCookiesViaCdp(inst.port)
      if (cookies.Token) return cookies
    } catch { /* Chrome 还没起来 */ }
    await sleep(2000)
  }
  throw new Error("等待网页登录超时（5 分钟），请重试")
}

// ── 额度与签到 ──────────────────────────────────────────────────────────────

const round2 = (n) => Math.round(Number(n) * 100) / 100
const clampPct = (n) => Math.max(0, Math.min(100, round2(Number(n) || 0)))
const grouped = (n) => Math.round(Number(n) || 0).toLocaleString("en-US")

function humanTokens(n) {
  const v = Number(n) || 0
  if (v >= 1e8) return `${(v / 1e8).toFixed(2).replace(/\.?0+$/, "")} 亿`
  if (v >= 1e4) return `${(v / 1e4).toFixed(1).replace(/\.0$/, "")} 万`
  return String(v)
}

function expireIso(value) {
  const s = String(value ?? "").trim()
  if (!s) return ""
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(s)) {
    const ms = Date.parse(s.replace(" ", "T") + "+08:00")
    return Number.isNaN(ms) ? "" : new Date(ms).toISOString()
  }
  const ms = Date.parse(s.includes("T") || /^\d+$/.test(s) ? s : `${s}T23:59:59+08:00`)
  return Number.isNaN(ms) ? "" : new Date(ms).toISOString()
}

function barOf(name, left, total, expire) {
  const remaining = Math.max(0, Math.round(left))
  const ceiling = Math.max(1, Math.round(total))
  const usedPct = clampPct((100 * (total - left)) / total)
  const iso = expireIso(expire)
  return {
    name,
    used: usedPct,
    amount: remaining,
    limit: ceiling,
    unit: "tokens",
    display: `${grouped(remaining)} / ${grouped(ceiling)} tokens · 剩余 ${round2(100 - usedPct)}%`,
    ...(iso ? { resetsAt: iso } : {}),
  }
}

function accountIdFromAny(data) {
  if (!data) return ""
  if (typeof data === "string") return ""
  if (Array.isArray(data)) return data.length ? accountIdFromAny(data[0]) : ""
  if (data.accountId !== undefined && data.accountId !== null && String(data.accountId).trim()) return String(data.accountId).trim()
  for (const key of ["list", "records", "rows"]) {
    if (Array.isArray(data[key]) && data[key].length) {
      const id = accountIdFromAny(data[key][0])
      if (id) return id
    }
  }
  return ""
}

async function resolveAccountId(session) {
  try {
    const st = await acx(session, "/llm/account/config/status", undefined, "GET")
    const id = accountIdFromAny(st)
    if (id) return id
  } catch (e) {
    if (e?.reason === "expired") throw e
  }
  try {
    const rows = await acx(session, "/user/users/cluster-user-detail", undefined, "GET")
    const arr = Array.isArray(rows) ? rows : Array.isArray(rows?.list) ? rows.list : []
    const id = accountIdFromAny(arr[0])
    if (id) return id
  } catch (e) {
    if (e?.reason === "expired") throw e
  }
  const groups = await acx(session, "/user/customer/group/curuser-group-list?start=0&limit=9999", undefined, "GET")
  const arr = Array.isArray(groups) ? groups : Array.isArray(groups?.list) ? groups.list : []
  const leader = arr.find((g) => g?.isGroupLeader === "Leader") || arr[0]
  const id = accountIdFromAny(leader)
  if (!id) throw new Error("读不到 accountId（config/status、cluster-user-detail、curuser-group-list 均无）")
  return id
}

// 活动列表里的 eligibilityReason / msg 可判断账号是否被未实名拦截（参考 dsh-scnet-connect scnet-benefits.js:189）
async function detectRealNameStatus(session) {
  try {
    const data = await acx(session, "/operation/market/activity/published/list", {
      activityName: "",
      activityType: "clientActivity",
      createBy: "",
      endTime: "",
      page: 1,
      size: 20,
      startTime: "",
      status: "enable",
      timeType: "activityTime",
    })
    const records = Array.isArray(data?.records) ? data.records : Array.isArray(data?.list) ? data.list : Array.isArray(data) ? data : []
    const blob = records.map((r) => `${r?.eligibilityReason || ""} ${r?.reason || ""} ${r?.msg || ""}`).join(" ")
    if (/MARKET050065|实名认证|实名验证|请先实名|完成实名|未实名/i.test(blob)) return { needsRealName: true }
    if (records.some((r) => r?.eligible === true)) return { needsRealName: false, hasEligibleActivity: true }
    return { needsRealName: false }
  } catch {
    return { needsRealName: false, unknown: true }
  }
}

async function queryUsage(session, auth) {
  const accountId = (await resolveAccountId(session)) || String(auth?.accountId || "")
  const data = await acx(session, "/charge/account/llmapi/resource/list/statistics", { accountId })
  const list = Array.isArray(data?.list) ? data.list : Array.isArray(data) ? data : []
  const rows = list.filter((r) => !r?.status || String(r.status) === "enable")
  const byModel = new Map()
  for (const row of rows) {
    const total = Number(row?.purchaseCount ?? 0)
    const left = Number(row?.balance ?? 0)
    if (!Number.isFinite(total) || total <= 0) continue
    const name = String(row?.resourceId || "LLMAPI")
    const cur = byModel.get(name) || { total: 0, left: 0, expire: "" }
    cur.total += total
    cur.left += Number.isFinite(left) ? left : 0
    const exp = String(row?.expireTime || "").slice(0, 10)
    if (exp > cur.expire) cur.expire = exp
    byModel.set(name, cur)
  }
  if (!byModel.size) {
    const rn = await detectRealNameStatus(session)
    const msg = rn.needsRealName
      ? "当前账号暂无生效免费额度包，且未完成实名认证（领取活动额度会被 MARKET050065 拦截）：请先到 scnet.cn 完成实名认证，再回到账号卡片点击「签到」领取免费额度"
      : "当前账号暂无生效免费额度包（可能未实名认证或需先领取活动额度）：可在账号卡片点击「签到」尝试领取；若签到提示 MARKET050065 / 未实名，请先到 scnet.cn 完成实名认证"
    return { balance: "暂无生效免费额度包", error: msg, windows: [], signIn: "kept" }
  }
  let totalAll = 0
  let leftAll = 0
  let earliest = ""
  const windows = []
  for (const [name, v] of byModel) {
    totalAll += v.total
    leftAll += v.left
    if (v.expire && (!earliest || v.expire < earliest)) earliest = v.expire
    windows.push(barOf(name, v.left, v.total, v.expire))
  }
  windows.sort((a, b) => a.name.localeCompare(b.name))
  windows.unshift(barOf("额度合计", leftAll, totalAll, earliest))
  return {
    balance: `可用 ${humanTokens(leftAll)} / ${humanTokens(totalAll)}`,
    user: String(auth?.accountId || auth?.uid || ""),
    windows,
    signIn: "kept",
  }
}

function activityText(a) {
  return [a?.activityName, a?.name, a?.activityGoals, a?.title, a?.plainActivityContent, a?.description, a?.contentLinkExtra, a?.contentLinkExtra2]
    .filter(Boolean).join(" ")
}

function isBigPromoActivity(a) {
  const t = activityText(a)
  // 每日活动即使在促销月也保留「每日」字样优先
  if (/每日/.test(t)) return false
  return /双十一|双11|双十二|双12|618|周年庆|新春|春节|开学季|限时特惠|一次性/i.test(t)
}

function isDailyTokenActivity(a) {
  if (!a || a.status && a.status !== "enable") return false
  if (isBigPromoActivity(a)) return false
  const t = activityText(a)
  if (a.hasResource !== true && a.hasResource !== undefined) return false
  if (a.badge?.includes?.("每日")) return true
  if (t.includes("每日") && (/token/i.test(t) || t.includes("免费") || t.includes("领取"))) return true
  if (/SCNet-Max/i.test(t) && (t.includes("免费") || t.includes("领取") || a.hasResource === true)) return true
  if (t.includes("免费领")) return true
  return false
}

function normalizeActivity(a) {
  const id = String(a?.marketActivityId || a?.activityCode || a?.id || "").trim()
  return { id, name: String(a?.activityName || a?.name || id), raw: a }
}

function parseRedeemStatusData(data, id) {
  if (data == null) return undefined
  if (typeof data === "number") return data
  if (typeof data === "string" && /^\d+$/.test(data.trim())) return Number(data.trim())
  if (Array.isArray(data?.activityStatusList)) {
    const hit = data.activityStatusList.find((x) => String(x?.activityCode ?? x?.marketActivityId ?? "") === String(id)) || data.activityStatusList[0]
    return hit ? parseRedeemStatusData(hit, id) : undefined
  }
  if (Array.isArray(data) && data.length) return parseRedeemStatusData(data[0], id)
  if (typeof data === "object" && data.status !== undefined) return Number(data.status)
  if (typeof data === "object" && data.redeemStatus !== undefined) return Number(data.redeemStatus)
  return undefined
}

async function redeemStatusSingle(session, activityId) {
  const data = await acx(session, "/market/coupon/redeem-status", { activityCode: activityId })
  return parseRedeemStatusData(data, activityId)
}

function sessionAccountKey(auth) {
  return sha256Hex(String(auth?.uid || auth?.accountId || sessionOf(auth)?.token || auth?.key || auth?.access || "unknown")).slice(0, 20)
}

function claimGapMs() {
  const n = Number(process.env.SCNET_CLAIM_GAP_MS)
  return Number.isFinite(n) && n >= 0 ? n : 1050
}

async function doCheckinOnce(session) {
  const data = await acx(session, "/operation/market/activity/published/list", {
    activityName: "",
    activityType: "clientActivity",
    createBy: "",
    endTime: "",
    page: 1,
    size: 20,
    startTime: "",
    status: "enable",
    timeType: "activityTime",
  })
  const records = Array.isArray(data?.records) ? data.records : Array.isArray(data?.list) ? data.list : Array.isArray(data) ? data : []
  const enabled = records.filter((r) => !r?.status || r.status === "enable")
  if (!enabled.length) {
    return { outcome: "ineligible", message: "当前没有进行中的 SCNet 免费福利活动（上游活动列表为空）" }
  }

  const daily = enabled.filter(isDailyTokenActivity).map(normalizeActivity).filter((a) => a.id)
  let targets = daily
  let fallbackUsed = false
  if (!targets.length) {
    // 保守回退：普通 clientActivity 且上游明确 eligible === true、非大促一次性活动
    targets = enabled
      .filter((a) => a.eligible === true && !isBigPromoActivity(a))
      .map(normalizeActivity)
      .filter((a) => a.id)
    fallbackUsed = targets.length > 0
  }
  if (!targets.length) {
    const names = enabled.map((r) => String(r.activityName || r.name || r.marketActivityId || "")).filter(Boolean).slice(0, 4).join("、")
    return {
      outcome: "ineligible",
      message: `当前有 ${enabled.length} 个活动但对本账号不可领或无每日免费 Token 活动（非每日/已过期/无资格${names ? `：${names}` : ""}）`,
    }
  }

  // v1.1 fix: NEVER pre-filter by upstream `eligible` before checking redeem-status.
  // Upstream flips `eligible` to false for many non-terminal reasons; redeem-status is the ground truth for claimed vs claimable.
  const eligibleTargets = targets
  // 先查批量状态，缺失项再单查
  const statuses = new Map()
  const ids = eligibleTargets.map((t) => t.id)
  if (ids.length > 1) {
    try {
      const b = await acx(session, "/market/coupon/redeem-status", { activityCodeList: ids, activityCode: ids[0] })
      const arr = Array.isArray(b?.activityStatusList) ? b.activityStatusList : []
      for (const row of arr) {
        const code = String(row?.activityCode || "")
        if (code && ids.includes(code)) {
          const st = parseRedeemStatusData(row, code)
          if (st !== undefined) statuses.set(code, st)
        }
      }
    } catch (e) {
      if (e?.reason === "expired") throw e
    }
  }
  for (const t of eligibleTargets) {
    if (!statuses.has(t.id)) {
      statuses.set(t.id, await redeemStatusSingle(session, t.id))
    }
  }

  const pending = eligibleTargets.filter((t) => statuses.get(t.id) !== 20)
  const alreadyCount = eligibleTargets.length - pending.length
  if (!pending.length) {
    return { outcome: "done", message: `今日 SCNet 福利已全部领取（${eligibleTargets.length} 项均已到账 status=20）` }
  }

  const confirmed = []
  const unconfirmed = []
  const rejected = []
  const gap = claimGapMs()
  let lastReqAt = 0
  const pace = async () => {
    const wait = Math.max(0, lastReqAt + gap - Date.now())
    if (wait > 0) await sleep(wait)
    lastReqAt = Date.now()
  }

  for (const t of pending) {
    try {
      await pace()
      let claimErr = null
      try {
        await acx(session, "/market/coupon/claim-and-redeem", { activityCode: t.id })
      } catch (e) {
        claimErr = e
        if (e?.reason === "expired") throw e
      }
      // 防假成功：每次领取后立刻回查 redeem-status，必须 status === 20 才算 claimed
      await pace()
      let st
      try {
        st = await redeemStatusSingle(session, t.id)
      } catch (e) {
        if (e?.reason === "expired") throw e
        st = undefined
      }
      if (st === 20) confirmed.push(t.name)
      else if (claimErr) rejected.push(`${t.name}(${String(claimErr.message).slice(0, 40)})`)
      else unconfirmed.push(`${t.name}(status=${st ?? "unknown"})`)
    } catch (e) {
      if (e?.reason === "expired") throw e
      unconfirmed.push(`${t.name}(异常)`)
    }
  }

  // v1.2: 精准识别上游未实名拦截 MARKET050065，不再报含糊的 failed（避免半小时重刷）
  if (!confirmed.length) {
    const allTxt = [...rejected, ...unconfirmed].join(" ")
    if (/MARKET050065|未.*实名认证/.test(allTxt)) {
      const bj = new Date(Date.now() + 8 * 3600_000)
      bj.setUTCHours(16, 20, 0, 0)
      if (bj.getTime() <= Date.now()) bj.setUTCDate(bj.getUTCDate() + 1)
      return { outcome: "ineligible", until: bj.toISOString(), message: "该 SCNet 账号未完成实名认证（上游返回 MARKET050065），实名认证后即可自动领取每日免费 Token 福利；请到 www.scnet.cn 完成实名" }
    }
  }

  const notes = [
    confirmed.length ? `已确认到账 ${confirmed.length} 项：${confirmed.join("、")}` : "",
    alreadyCount ? `此前已领 ${alreadyCount} 项` : "",
    unconfirmed.length ? `回查未确认到账 ${unconfirmed.length} 项：${unconfirmed.join("、")}` : "",
    rejected.length ? `领取被拒 ${rejected.length} 项：${rejected.join("、")}` : "",
    fallbackUsed ? "（普通 clientActivity 回退领取）" : "",
  ].filter(Boolean).join("；")

  if (confirmed.length > 0) {
    const res = { outcome: "claimed", message: notes.slice(0, 290) }
    return res
  }
  const bj2 = new Date(Date.now() + 8 * 3600_000); bj2.setUTCHours(16, 20, 0, 0)
  if (bj2.getTime() <= Date.now()) bj2.setUTCDate(bj2.getUTCDate() + 1)
  return { outcome: "ineligible", until: bj2.toISOString(), message: `SCNet 今日福利暂不可领（上游标记当前账号无领取资格/活动限制）：${notes}`.slice(0, 290) }
}

// ── 模型目录 ────────────────────────────────────────────────────────────────

let cachedKey = null
let cachedKeyAt = 0
let cachedCatalog = null
let cachedCatalogAt = 0

function keysFromClient() {
  const out = []
  try {
    for (const f of readdirSync(CRED_DIR)) {
      if (!f.endsWith(".json")) continue
      const p = join(CRED_DIR, f)
      try {
        const d = JSON.parse(readFileSync(p, "utf8"))
        const k = d?.scnet?.key || d?.key
        if (typeof k === "string" && k.length > 10) out.push({ key: k, file: f, mtime: statSync(p).mtimeMs })
      } catch { /* ignore */ }
    }
  } catch { /* ignore */ }
  return out.sort((a, b) => b.mtime - a.mtime)
}

async function clientKey() {
  if (cachedKey && Date.now() - cachedKeyAt < 300_000) return cachedKey
  const candidates = keysFromClient()
  if (candidates[0]) {
    cachedKey = candidates[0].key
    cachedKeyAt = Date.now()
    return cachedKey
  }
  throw new Error(`本机客户端凭据目录（${CRED_DIR}）无可用 Key，请粘贴 sk- API Key`)
}

async function resolveCred(raw) {
  const s = String(raw ?? "").trim()
  if (!s || /^(local|auto|本机|自动)$/i.test(s)) {
    return { baseUrl: BASE, apiKey: await clientKey(), models: null }
  }
  if (s.startsWith("{")) {
    const j = JSON.parse(s)
    const apiKey = j.apiKey || j.key
    if (!apiKey) throw new Error("凭据 JSON 缺少 apiKey")
    return { baseUrl: String(j.baseUrl || j.baseURL || BASE).replace(/\/+$/, ""), apiKey, models: Array.isArray(j.models) && j.models.length ? j.models : null }
  }
  return { baseUrl: BASE, apiKey: s, models: null }
}

function clientCatalog() {
  if (cachedCatalog && Date.now() - cachedCatalogAt < 300_000) return cachedCatalog
  try {
    const d = JSON.parse(readFileSync(MODELS_FILE, "utf8"))
    const list = d?.providers?.scnet?.models
    if (Array.isArray(list)) {
      const map = {}
      for (const m of list) {
        if (!m?.id) continue
        map[m.id] = {
          name: m.name || m.id,
          context: m.contextWindow,
          output: m.maxTokens,
          reasoning: !!m.reasoning,
          tool_call: m.toolCalling !== false,
          input: Array.isArray(m.input) ? m.input : ["text"],
        }
      }
      cachedCatalog = map
      cachedCatalogAt = Date.now()
      return map
    }
  } catch { /* ignore */ }
  return {}
}

function toModel(id, meta) {
  const m = meta?.[id] ?? {}
  return {
    name: m.name || id,
    limit: { context: m.context ?? 131072, output: m.output ?? 32768 },
    reasoning: m.reasoning ?? false,
    tool_call: m.tool_call ?? true,
    modalities: { input: m.input ?? ["text"] },
  }
}

async function platformModels(baseUrl, key) {
  const r = await fetch(`${baseUrl}/models`, { headers: { authorization: `Bearer ${key}` }, signal: AbortSignal.timeout(20000) })
  if (!r.ok) throw new Error(`/models 返回 ${r.status}`)
  const d = await r.json()
  return (d?.data ?? []).map((m) => m.id).filter(Boolean)
}

// SCNet2API catalog.go FetchModels：平台面 GET /acx/llm/api/console/model，筛选 LLM 类型并读取 priceLabel=maxToken 等元数据
async function consoleModels(session) {
  if (!session || !session.cookie && !session.token) return {}
  const data = await acx(session, "/llm/api/console/model", undefined, "GET")
  const rows = Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : Array.isArray(data?.records) ? data.records : Array.isArray(data?.list) ? data.list : []
  const out = {}
  for (const r of rows) {
    if (r?.modelType && String(r.modelType).toUpperCase() !== "LLM") continue
    const id = String(r?.modelName || r?.id || "").trim()
    if (!id || r?.disabled || String(r?.visibility) === "0") continue
    const input = ["text"]
    const mods = Array.isArray(r?.modalities?.input) ? r.modalities.input : []
    if (mods.some((m) => String(m).toLowerCase() === "image")) input.push("image")
    const maxK = Number(r?.maxToken || 0)
    const tags = Array.isArray(r?.tags) ? r.tags.map((t) => String(t?.code || t || "")) : []
    out[id] = {
      name: String(r?.displayName || id),
      context: maxK > 0 ? maxK * 1024 : 1048576,
      output: 131072,
      reasoning: tags.some((t) => /deep_reasoning/i.test(t)) || undefined,
      tool_call: true,
      input,
      priceLabel: r?.priceLabel ? String(r.priceLabel).toLowerCase() : undefined,
    }
  }
  return out
}

async function apiKeyForAuth(auth) {
  if (!auth || typeof auth !== "object") return null
  const metaBase = typeof auth.metadata?.baseUrl === "string" ? auth.metadata.baseUrl.replace(/\/+$/, "") : ""
  if (auth.type === "api" || (!auth.type && auth.key)) {
    const k = String(auth.key ?? "").trim()
    if (!k) return null
    const cred = await resolveCred(k)
    return { baseURL: metaBase || cred.baseUrl, apiKey: cred.apiKey }
  }
  const access = String(auth.access || "").trim()
  if (access.startsWith("sk-")) return { baseURL: metaBase || BASE, apiKey: access }
  const keyDirect = String(auth.key || "").trim()
  if (keyDirect.startsWith("sk-")) return { baseURL: metaBase || BASE, apiKey: keyDirect }
  const session = sessionOf(auth)
  if (!session) return null
  const { key, baseUrl } = await ensureApiKeyForSession(session)
  return { baseURL: metaBase || baseUrl || BASE, apiKey: key }
}

function failedAuth(e) {
  return { type: "failed", error: String(e?.message || e || "登录失败").slice(0, 500) }
}

// ── 插件入口（唯一导出函数引用，default 与 named 同一引用） ──────────────────

export const SCNetPlugin = async ({ client } = {}) => {
  const log = (level, message) => {
    try { client?.app?.log?.({ body: { service: PROVIDER, level, message } }) } catch { /* ignore */ }
  }

  const runCheckin = async (getAuth, retried = false) => {
    let auth
    try {
      auth = typeof getAuth === "function" ? await getAuth() : getAuth
    } catch (e) {
      return { outcome: "failed", message: `读取登录态失败：${e?.message || e}`, signIn: "kept" }
    }
    const session = sessionOf(auth)
    if (!session || (!session.cookie && !session.token)) {
      return { outcome: "ineligible", message: "该槽位没有网页会话 Cookie（可能是纯 sk- API Key），无法调用福利接口；请用「一键导入本机 SCNet 会话」或短信登录导入带 Cookie 的会话" }
    }
    const lockName = `checkin-${sessionAccountKey(auth)}`
    try {
      return await withLock(lockName, async () => {
        try {
          return await doCheckinOnce(session)
        } catch (e) {
          if (e?.reason === "expired" || e?.signIn === "expired" || e?.status === 401) {
            if (!retried) {
              try {
                const refreshed = await refreshAuthSmart(auth)
                const retrySession = sessionOf(refreshed)
                if (!retrySession) return { outcome: "failed", message: "续期后未取得可用会话 Cookie", signIn: "kept" }
                try {
                  return await doCheckinOnce(retrySession)
                } catch (e2) {
                  if (e2?.reason === "expired" || e2?.status === 401) {
                    return { outcome: "failed", signIn: "expired", message: "会话已过期且自动续期后仍被上游明确判定未登录，请重新登录" }
                  }
                  return { outcome: "failed", message: `续期后领取异常：${String(e2?.message || e2).slice(0, 220)}`, signIn: "kept" }
                }
              } catch (re) {
                if (re?.reason === "expired" || re?.signIn === "expired") {
                  return { outcome: "failed", signIn: "expired", message: "会话与 desktopToken 均已失效（上游明确返回未登录），请重新登录" }
                }
                return { outcome: "failed", message: `会话续期暂时失败（保留登录态稍后重试）：${String(re?.message || re).slice(0, 200)}`, signIn: "kept" }
              }
            }
            return { outcome: "failed", signIn: "kept", message: "会话续期后仍受限（保留登录态稍后重试）" }
          }
          return { outcome: "failed", message: `SCNet 签到查询异常：${String(e?.message || e).slice(0, 240)}`, signIn: "kept" }
        }
      }, { timeoutMs: 20000 })
    } catch (e) {
      return { outcome: "failed", message: `SCNet 签到并发锁等待失败：${String(e?.message || e).slice(0, 200)}`, signIn: "kept" }
    }
  }

  const methods = [
    {
      type: "oauth",
      label: "手机号验证码登录（API 短信，无需浏览器）",
      prompts: [{ type: "text", key: "phone", message: "手机号（接收 SCNet 短信验证码）", placeholder: "13800000000" }],
      async authorize(inputs, ctx = {}) {
        try {
          const phone = String(inputs?.phone || inputs?.phoneNum || "").replace(/[^\d]/g, "")
          const sent = await sendPhoneCode(phone)
          return {
            url: "",
            opened: true,
            method: "code",
            instructions: `验证码已发送至 ${phone.slice(0, 3)}****${phone.slice(-4)}，请输入 6 位短信验证码完成登录。`,
            async callback(code, cbCtx = {}) {
              const sig = cbCtx.signal || ctx.signal
              void sig
              const value = String(typeof code === "string" ? code : code?.code ?? "").trim()
              if (!/^\d{4,8}$/.test(value)) return { type: "failed", error: "请输入正确的短信验证码" }
              try {
                const out = await loginBySmsCode(sent.phoneNum, value, sent.cookie)
                const fresh = await refreshSessionCookies(out.session).catch(() => null)
                const session = fresh?.session || out.session
                const key = fresh?.key || out.key
                const desktopToken = out.desktopToken || fresh?.desktopToken || ""
                return sessionToAuthFields(session, key, { uid: out.uid || fresh?.uid, accountId: fresh?.accountId || out.uid || sent.phoneNum, desktopToken, metadata: { baseUrl: BASE, ...(desktopToken ? { desktopToken } : {}) } })
              } catch (e) {
                return failedAuth(e)
              }
            },
          }
        } catch (e) {
          return failedAuth(e)
        }
      },
    },
    {
      type: "oauth",
      label: "独立 Chrome 窗口网页登录（自动抓会话 Cookie）",
      async authorize(_inputs, ctx = {}) {
        try {
          const url = `${WWW}/ui/console/index.html#/llm/free-credit`
          const inst = await spawnChromeLoginUrl(url)
          return {
            url: "",
            opened: true,
            method: "auto",
            instructions: "已在独立 Google Chrome 窗口中打开 SCNet（使用独立临时 profile，不影响默认浏览器）。请在窗口内扫码或短信登录，登录成功后插件会自动抓取会话并关闭该窗口。",
            async callback(_code, cbCtx = {}) {
              const signal = cbCtx.signal || ctx.signal
              try {
                const cookies = await waitForChromeCookies(inst, signal)
                const session = { jwt: cookies.Token, token: cookies.Token, cookie: cookieHeader(cookies), cookies }
                const fresh = await refreshSessionCookies(session)
                return sessionToAuthFields(fresh.session, fresh.key, { uid: fresh.uid, accountId: fresh.accountId || fresh.uid, desktopToken: fresh.desktopToken, metadata: { baseUrl: BASE, ...(fresh.desktopToken ? { desktopToken: fresh.desktopToken } : {}) } })
              } catch (e) {
                return failedAuth(e)
              } finally {
                inst.kill()
              }
            },
          }
        } catch (e) {
          return failedAuth(e)
        }
      },
    },
    {
      type: "oauth",
      label: "账号密码登录（RSA 加密）",
      prompts: [
        { type: "text", key: "username", message: "SCNet 用户名 / 手机号", placeholder: "手机号或用户名" },
        { type: PW_FIELD, key: PW_FIELD, message: "密码" },
      ],
      async authorize(inputs) {
        const username = String(inputs?.username ?? "").trim()
        const pwd = String(inputs?.[PW_FIELD] ?? "")
        if (!username || !pwd) return failedAuth(new Error("用户名和密码不能为空"))
        try {
          const out = await loginByPassword(username, pwd)
          const cookies = out.session.cookies || {}
          const res = sessionToAuthFields(out.session, out.key, { uid: out.uid, accountId: username, desktopToken: out.desktopToken, metadata: { baseUrl: BASE, ...(out.desktopToken ? { desktopToken: out.desktopToken } : {}) } })
          if (!cookies.Token && out.session.jwt) res.session = JSON.stringify({ jwt: out.session.jwt, cookie: out.session.cookie })
          return {
            url: "",
            opened: true,
            method: "auto",
            instructions: "账号密码验证成功，正在完成登录。",
            async callback() { return res },
          }
        } catch (e) {
          return failedAuth(e)
        }
      },
    },
    {
      type: "api",
      label: "粘贴 API Key (sk-...)",
      placeholder: "sk-...",
    },
    {
      type: "api",
      keyless: true,
      label: "一键导入本机已有 SCNet 会话（免短信）",
      async authorize() {
        try {
          return await importLocalSession()
        } catch (e) {
          return failedAuth(e)
        }
      },
    },
    {
      type: "api",
      label: "从本机 SCNet 客户端凭据目录导入（local）",
      placeholder: "local",
    },
  ]

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER] ??= {
        name: PROVIDER_NAME,
        npm: "@ai-sdk/openai-compatible",
        api: BASE,
        website: WWW,
        models: Object.fromEntries(
          Object.entries(STATIC_CATALOG).map(([id, m]) => [
            id,
            { name: m.name, limit: m.limit, reasoning: m.reasoning, tool_call: m.tool_call, modalities: m.modalities },
          ]),
        ),
      }
    },

    provider: {
      id: PROVIDER,
      async models(provider, { auth } = {}) {
        try {
          const cred = await apiKeyForAuth(auth)
          const meta = { ...clientCatalog() }
          // 补充 /acx/llm/api/console/model 的客户端免费模型元数据（如 SCNet-Max priceLabel=free）；
          // 这些模型与现有 sk- Key 一样走 https://api.scnet.cn/api/llm/v1，无需改 baseURL。
          try {
            const session = sessionOf(auth)
            if (session) Object.assign(meta, await consoleModels(session))
          } catch { /* 平台目录不可达时忽略 */ }
          const fallbackMetaModels = (extraIds = []) => {
            const ids = [...new Set([...extraIds, ...Object.keys(STATIC_CATALOG), "SCNet-Max"])]
            return Object.fromEntries(ids.map((id) => {
              const sm = STATIC_CATALOG[id]
              const base = sm ? { name: sm.name, context: sm.limit.context, output: sm.limit.output, reasoning: sm.reasoning, tool_call: sm.tool_call, input: sm.modalities.input } : {}
              return [id, toModel(id, { ...meta, [id]: { ...base, ...(meta[id] || {}) } })]
            }))
          }
          if (!cred?.apiKey) {
            return Object.keys(meta).length ? fallbackMetaModels() : provider.models
          }
          let ids = []
          try { ids = await platformModels(cred.baseURL || BASE, cred.apiKey) } catch { ids = [] }
          // 若网关 /models 没列出 SCNet-Max 或平台免费模型，但 console 目录有且标记免费/客户端目录有，合并进来
          const extraFree = Object.entries(meta).filter(([, m]) => m?.priceLabel === "free" || m?.isClientFree).map(([id]) => id)
          const mergedIds = selectedIds([...new Set([...ids, ...(ids.length ? extraFree : []), ...Object.keys(clientCatalog())])])
          if (!mergedIds.length) return fallbackMetaModels(ids)
          const out = fallbackMetaModels(mergedIds)
          return out
        } catch {
          const meta = clientCatalog()
          const ids = selectedIds(Object.keys(meta))
          if (ids.length) return Object.fromEntries(ids.map((id) => [id, toModel(id, meta)]))
          return provider.models
        }
      },
    },

    auth: {
      provider: PROVIDER,
      ...(ICON ? { icon: ICON } : {}),
      maxConcurrency: 4,
      refreshLead: 60 * 60_000,
      methods,

      async loader(getAuth) {
        const auth = typeof getAuth === "function" ? await getAuth() : getAuth
        try {
          const r = await apiKeyForAuth(auth)
          if (!r?.apiKey) return {}
          log("info", "loader 已注入 SCNet API Key")
          return r
        } catch (e) {
          log("warn", `loader 获取 API Key 失败：${e?.message || e}`)
          return {}
        }
      },

      async refresh(stored) {
        if (!stored || typeof stored !== "object") return undefined
        // 纯 API Key 形态（无 cookies、无 desktopToken、无网页会话）：无需 Cookie 续期，直接续期 expires 即可
        const session = sessionOf(stored)
        const hasCookies = Boolean(session && (session.cookies?.Token || session.cookies?.jsessionid || session.cookie || session.token))
        if (!hasCookies && !desktopTokenOf(stored)) {
          if (stored.type === "api") return undefined
          if (String(stored.access || stored.key || "").startsWith("sk-")) {
            return { ...stored, expires: Date.now() + KEY_TTL_MS }
          }
        }
        return refreshAuthSmart(stored)
      },

      async usage(getAuth) {
        let auth
        try {
          auth = typeof getAuth === "function" ? await getAuth() : getAuth
        } catch (e) {
          return { error: `读取登录态失败：${e?.message || e}`, windows: [], signIn: "kept" }
        }
        const session = sessionOf(auth)
        if (!session || (!session.cookie && !session.token)) {
          // 没有网页 Cookie 但持有 desktopToken：先换临时会话再查额度
          const dt = desktopTokenOf(auth)
          if (dt) {
            try {
              const fresh = await loginByDesktopToken(dt, auth?.cookies)
              return await queryUsage(fresh.session, auth)
            } catch (e) {
              if (e?.reason === "expired") return { error: "登录凭证已过期（上游明确返回未登录），请重新登录", windows: [], signIn: "expired" }
              return { error: `读取额度暂时失败：${e?.message || e}`, windows: [], signIn: "kept" }
            }
          }
          return { error: "纯 API Key 无网页会话，无法查询额度明细（可使用「一键导入本机 SCNet 会话」）", windows: [], signIn: "kept" }
        }
        try {
          return await queryUsage(session, auth)
        } catch (e) {
          if (e?.reason === "expired" || e?.signIn === "expired" || e?.status === 401) {
            try {
              const refreshed = await refreshAuthSmart(auth)
              const retrySession = sessionOf(refreshed) || session
              const u = await queryUsage(retrySession, { ...auth, ...(refreshed || {}) })
              return { ...u, signIn: "kept" }
            } catch (e2) {
              // 只有原会话与自动续期后的会话都被上游明确判定未登录/过期才报 expired
              if (e?.reason === "expired" && e2?.reason === "expired") {
                return { error: "登录会话已过期且自动续期未成功，请重新登录", windows: [], signIn: "expired" }
              }
              return { error: `读取额度暂时失败（已保留登录态）：${String(e2?.message || e2).slice(0, 180)}`, windows: [], signIn: "kept" }
            }
          }
          return { error: `读取额度失败：${e?.message || e}`, windows: [], signIn: "kept" }
        }
      },

      async checkin(getAuth) {
        return runCheckin(getAuth, false)
      },
    },
  }
}

export default SCNetPlugin

export const _internal = {
  PROVIDER,
  BASE,
  ACX,
  rsaEncrypt,
  sessionOf,
  isDailyTokenActivity,
  loginByPassword,
  sendPhoneCode,
  loginBySmsCode,
  importLocalSession,
  apiKeyForAuth,
  refreshSessionCookies,
  loginByDesktopToken,
  isDesktopToken,
  extractDesktopTokenFromLogin,
  parseRedeemStatusData,
  parseCookieInput,
  findChromeExe,
}
