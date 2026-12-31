import 'dotenv/config';
import express from 'express';
import type { Request, Response } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { Readable } from 'stream';
import type { ReadableStream as WebReadableStream } from 'stream/web';
import { AsyncLocalStorage } from 'async_hooks';
import { fileURLToPath } from 'url';
import { fetch as undiciFetch, ProxyAgent } from 'undici';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function parseCliArg(names: string[]): string | undefined {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    for (const name of names) {
      if (arg === name && args[i + 1]) return args[i + 1];
      if (arg.startsWith(`${name}=`)) return arg.slice(name.length + 1);
    }
  }
  return undefined;
}

const app = express();
app.set('trust proxy', 1);
const isProd = process.env.NODE_ENV === 'production' || process.argv.includes('--prod');
const PORT = Number(parseCliArg(['--port', '-p']) ?? process.env.PORT) || (isProd ? 8080 : 3000);
const HOST = parseCliArg(['--host', '-H']) ?? process.env.HOST ?? '0.0.0.0';

app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  const origin = String(req.headers.origin || '').trim();
  if (origin && isSameOriginRequest(req)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Vary', 'Origin');
  }
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Range, X-Session-Id, Authorization, X-Proxy-Config');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
});

const DATA_DIR = path.join(__dirname, '.data');
const USER_STORE_FILE = path.join(DATA_DIR, 'user_store.json');
const PROXY_STORE_FILE = path.join(DATA_DIR, 'proxy_config.json');
const PROXY_ADMIN_FILE = path.join(DATA_DIR, '.proxy_admin.json');
const SECRET_FILE = path.join(DATA_DIR, '.session_secret');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function getPersistentSessionSecret(): string {
  const envSecret = String(process.env.SESSION_TOKEN_SECRET || '').trim();
  if (envSecret) return envSecret;
  try {
    if (fs.existsSync(SECRET_FILE)) {
      const saved = fs.readFileSync(SECRET_FILE, 'utf8').trim();
      if (saved.length >= 32) return saved;
    }
    ensureDataDir();
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(SECRET_FILE, generated, { encoding: 'utf8', mode: 0o600 });
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
}

const SESSION_COOKIE_NAME = 'l2r_remember_token';
const VAULT_COOKIE_NAME = 'l2r_session_vault';
const DEVICE_COOKIE_NAME = 'l2r_device_id';
// Chrome caps persistent cookie Max-Age at 400 days; we re-issue on every /api/auth/session check so it rolls forward permanently.
const PERMANENT_COOKIE_MAX_AGE_SECS = 400 * 24 * 60 * 60;
const DEVICE_COOKIE_MAX_AGE_SECS = 400 * 24 * 60 * 60;
const SESSION_TOKEN_SECRET = getPersistentSessionSecret();

const CRED_ENC_KEY = crypto
  .createHash('sha256')
  .update(String(process.env.CRED_ENC_SECRET || SESSION_TOKEN_SECRET))
  .digest();

function encryptCredentials(payload: { loginId: string; password: string }): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', CRED_ENC_KEY, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

function decryptCredentials(blob?: string): { loginId: string; password: string } | null {
  if (!blob) return null;
  try {
    const [ivB64, tagB64, dataB64] = blob.split('.');
    if (!ivB64 || !tagB64 || !dataB64) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', CRED_ENC_KEY, Buffer.from(ivB64, 'base64url'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(dataB64, 'base64url')),
      decipher.final()
    ]).toString('utf8');
    const parsed = JSON.parse(plain) as { loginId?: string; password?: string };
    return parsed.loginId && parsed.password ? { loginId: parsed.loginId, password: parsed.password } : null;
  } catch {
    return null;
  }
}

const VIDYAGRAM_SITE_URL = String(process.env.VIDYAGRAM_SITE_URL || 'https://www.vidyagram.online')
  .trim()
  .replace(/\/+$/, '');
const VIDYAGRAM_API_BASE = String(process.env.VIDYAGRAM_API_BASE || 'https://backend.vidyagramar.com/api')
  .trim()
  .replace(/\/+$/, '');
const VIDYAGRAM_CUSTOMER_ID = Number(process.env.VIDYAGRAM_CUSTOMER_ID || 781);

const UPSTREAM_HEADERS: Record<string, string> = {
  Origin: VIDYAGRAM_SITE_URL,
  Referer: `${VIDYAGRAM_SITE_URL}/`,
  Accept: 'application/json, text/plain, */*'
};

function isCloudflareBlockHtml(status: number, contentType: string, bodySnippet: string): boolean {
  if (status !== 403 && status !== 503) return false;
  if (!/text\/html/i.test(contentType) && !/<!doctype html|<html/i.test(bodySnippet)) return false;
  return /cloudflare|attention required|cf-error|just a moment|checking your browser/i.test(bodySnippet);
}

function getCloudflareBlockMessage(res: globalThis.Response, action = 'this request'): string {
  const rayId = String(res.headers.get('cf-ray') || '').trim();
  const rayNote = rayId ? ` (Ray ID: ${rayId})` : '';
  return `Vidyagram's Cloudflare firewall blocked ${action} from this server IP (HTTP ${res.status})${rayNote}. Run the app from a local/non-blocked network or configure VIDYAGRAM_API_BASE to an authorized endpoint.`;
}

function parseJsonText<T>(rawText: string): T | null {
  if (!rawText) return null;
  try {
    return JSON.parse(rawText) as T;
  } catch {
    return null;
  }
}

function stripHeaderCaseInsensitive(headers: HeadersInit | undefined, namesToStrip: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  const stripSet = new Set(namesToStrip.map((n) => n.toLowerCase()));
  if (!headers) return out;
  if (headers instanceof Headers) {
    headers.forEach((v, k) => {
      if (!stripSet.has(k.toLowerCase())) out[k] = v;
    });
  } else if (Array.isArray(headers)) {
    for (const [k, v] of headers) {
      if (!stripSet.has(k.toLowerCase())) out[k] = v;
    }
  } else {
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined && !stripSet.has(k.toLowerCase())) out[k] = String(v);
    }
  }
  return out;
}

interface NormalizedBatch {
  id: string;
  title: string;
  thumbnail: string;
  category?: string;
  tag?: string;
}

interface SessionRecord {
  sessionId: string;
  deviceId: string;
  userId: string;
  loginId: string;
  firstName: string;
  token: string;
  encCreds?: string;
  enrolledIds: string[];
  permanent: boolean;
  rememberMe?: boolean;
  createdAt: string;
  expiresAt?: string;
  lastActiveAt?: string;
}

interface SessionJwtPayload {
  sub: string;
  sid: string;
  did: string;
  perm?: boolean;
  rm?: boolean;
  iat: number;
  exp: number;
}

type ReloginResult = 'ok' | 'auth_rejected' | 'transient_error';

interface BatchVideoRecord {
  id: string;
  batchId: string;
  sourceCourseId: string;
  parentId: string;
  title: string;
  materialType: 'VIDEO' | 'AUDIO';
  thumbnail: string;
  durationSecs: string;
  eventDate: string;
  teacherName: string;
  ytUrl: string;
  directUrl: string;
  pdfUrl: string;
  classPdfs: Array<{ id: string; title: string; pdf_link: string; sizeBytes: number }>;
  liveStatus: number;
  updatedAt: string;
}

interface StoredBatchRecord extends NormalizedBatch {
  addedAt: string;
  updatedAt: string;
}

interface PersistedUserStore {
  sessions: Record<string, SessionRecord>;
  enrolledByUser: Record<string, string[]>;
  batchCatalog: Record<string, StoredBatchRecord>;
  batchUsers: Record<string, string[]>;
  userBatches: Record<string, string[]>;
  batchVideos: Record<string, Record<string, BatchVideoRecord>>;
}

function getRequestHost(req: Request): string {
  const fwd = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  return (fwd || String(req.headers.host || '')).toLowerCase();
}

function isSameOriginRequest(req: Request): boolean {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true;
  try {
    const parsed = new URL(origin);
    const reqHost = getRequestHost(req);
    return Boolean(reqHost) && parsed.host.toLowerCase() === reqHost;
  } catch {
    return false;
  }
}

function isCsrfSafeMutation(req: Request): boolean {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return true;
  const origin = String(req.headers.origin || '').trim();
  if (origin) return isSameOriginRequest(req);
  return Boolean(req.headers['x-requested-with'] || req.headers['x-session-id'] || req.headers.authorization);
}

function parseCookies(req: Request): Record<string, string> {
  const raw = String(req.headers.cookie || '');
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(input: string): string {
  const b64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  return Buffer.from(b64 + pad, 'base64').toString('utf8');
}

function signSessionJwt(payload: SessionJwtPayload): string {
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const unsigned = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac('sha256', SESSION_TOKEN_SECRET).update(unsigned).digest();
  return `${unsigned}.${base64UrlEncode(sig)}`;
}

function verifySessionJwt(token: string): SessionJwtPayload | null {
  const parts = String(token || '').trim().split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;
  try {
    const header = JSON.parse(base64UrlDecode(headerB64)) as { alg?: string };
    if (header.alg !== 'HS256') return null;
    const unsigned = `${headerB64}.${payloadB64}`;
    const expectedSig = base64UrlEncode(crypto.createHmac('sha256', SESSION_TOKEN_SECRET).update(unsigned).digest());
    const sigBuf = Buffer.from(sigB64, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
    const payload = JSON.parse(base64UrlDecode(payloadB64)) as Partial<SessionJwtPayload>;
    if (!payload.sub || !payload.sid || !payload.did) return null;
    const isPermanent = payload.perm === true;
    if (!isPermanent && (typeof payload.exp !== 'number' || payload.exp <= Math.floor(Date.now() / 1000))) {
      return null;
    }
    return {
      sub: String(payload.sub),
      sid: String(payload.sid),
      did: String(payload.did),
      perm: isPermanent,
      rm: Boolean(payload.rm),
      iat: Number(payload.iat || 0),
      exp: Number(payload.exp || Math.floor(Date.now() / 1000) + PERMANENT_COOKIE_MAX_AGE_SECS)
    };
  } catch {
    return null;
  }
}

function isSecureRequest(req?: Request): boolean {
  if (!req) return true;
  if (req.secure) return true;
  const fwdProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (fwdProto === 'https') return true;
  const origin = String(req.headers.origin || '').trim().toLowerCase();
  if (origin.startsWith('https://')) return true;
  const host = getRequestHost(req);
  if (/^(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$/i.test(host)) return false;
  return true;
}

function appendHttpOnlyCookie(res: Response, name: string, value: string, maxAgeSecs?: number, req?: Request) {
  const secure = isSecureRequest(req);
  const attrs = secure
    ? [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'Secure', 'SameSite=None', 'Partitioned']
    : [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax'];
  if (typeof maxAgeSecs === 'number') {
    attrs.push(`Max-Age=${Math.max(0, Math.floor(maxAgeSecs))}`);
    attrs.push(`Expires=${new Date(Date.now() + maxAgeSecs * 1000).toUTCString()}`);
  }
  res.append('Set-Cookie', attrs.join('; '));
}

interface VaultPayload {
  s: string; // sessionId
  d: string; // deviceId
  u: string; // userId
  l: string; // loginId
  f: string; // firstName
  t?: string; // upstream Vidyagram token (omitted if cookie size would exceed limit)
  c?: string; // encrypted Vidyagram credentials (encCreds)
  a?: string; // createdAt ISO
}

function encryptVaultBlob(payload: VaultPayload): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', CRED_ENC_KEY, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

function decryptVaultBlob(blob?: string): VaultPayload | null {
  if (!blob) return null;
  try {
    const [ivB64, tagB64, dataB64] = blob.split('.');
    if (!ivB64 || !tagB64 || !dataB64) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', CRED_ENC_KEY, Buffer.from(ivB64, 'base64url'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(dataB64, 'base64url')),
      decipher.final()
    ]).toString('utf8');
    const parsed = JSON.parse(plain) as Partial<VaultPayload>;
    if (!parsed.s || !parsed.d || !parsed.u || !parsed.l) return null;
    return {
      s: String(parsed.s),
      d: String(parsed.d),
      u: String(parsed.u),
      l: String(parsed.l),
      f: String(parsed.f || parsed.l),
      ...(parsed.t ? { t: String(parsed.t) } : {}),
      ...(parsed.c ? { c: String(parsed.c) } : {}),
      ...(parsed.a ? { a: String(parsed.a) } : {})
    };
  } catch {
    return null;
  }
}

function buildVaultCookieValue(session: SessionRecord): string {
  const withToken: VaultPayload = {
    s: session.sessionId,
    d: session.deviceId,
    u: session.userId,
    l: session.loginId,
    f: session.firstName,
    ...(session.token ? { t: session.token } : {}),
    ...(session.encCreds ? { c: session.encCreds } : {}),
    a: session.createdAt
  };
  const encodedWithToken = encryptVaultBlob(withToken);
  // Keep well under the browser 4096-byte cookie limit; if too big, drop token and keep encCreds so server can auto re-login.
  if (encodedWithToken.length <= 3500) return encodedWithToken;
  const compact: VaultPayload = {
    s: session.sessionId,
    d: session.deviceId,
    u: session.userId,
    l: session.loginId,
    f: session.firstName,
    ...(session.encCreds ? { c: session.encCreds } : {}),
    a: session.createdAt
  };
  return encryptVaultBlob(compact);
}

function clearSessionCookie(res: Response, req?: Request) {
  appendHttpOnlyCookie(res, SESSION_COOKIE_NAME, '', 0, req);
  appendHttpOnlyCookie(res, VAULT_COOKIE_NAME, '', 0, req);
}

function getOrCreateDeviceId(req: Request): string {
  const cookies = parseCookies(req);
  const existing = String(cookies[DEVICE_COOKIE_NAME] || '').trim();
  if (/^[a-zA-Z0-9_-]{16,100}$/.test(existing)) return existing;
  return crypto.randomUUID();
}

function setSessionCookies(res: Response, session: SessionRecord, req?: Request) {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + PERMANENT_COOKIE_MAX_AGE_SECS;
  const jwt = signSessionJwt({
    sub: session.userId,
    sid: session.sessionId,
    did: session.deviceId,
    perm: true,
    iat: nowSec,
    exp: expSec
  });
  appendHttpOnlyCookie(res, SESSION_COOKIE_NAME, jwt, PERMANENT_COOKIE_MAX_AGE_SECS, req);
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, session.deviceId, DEVICE_COOKIE_MAX_AGE_SECS, req);
  const vaultVal = buildVaultCookieValue(session);
  if (vaultVal.length <= 3800) {
    appendHttpOnlyCookie(res, VAULT_COOKIE_NAME, vaultVal, PERMANENT_COOKIE_MAX_AGE_SECS, req);
  }
}

function ensurePermanentSession(session: SessionRecord): boolean {
  let changed = false;
  if (session.permanent !== true) {
    session.permanent = true;
    changed = true;
  }
  if ('rememberMe' in session) {
    delete session.rememberMe;
    changed = true;
  }
  if ('expiresAt' in session) {
    delete session.expiresAt;
    changed = true;
  }
  return changed;
}

function loadUserStore(): PersistedUserStore {
  try {
    if (fs.existsSync(USER_STORE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(USER_STORE_FILE, 'utf8')) as Partial<PersistedUserStore>;
      const loadedSessions = parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {};
      let migrated = false;
      for (const [sid, sess] of Object.entries(loadedSessions)) {
        if (!sess || typeof sess !== 'object') {
          delete loadedSessions[sid];
          migrated = true;
          continue;
        }
        if (ensurePermanentSession(sess)) migrated = true;
      }
      const store: PersistedUserStore = {
        sessions: loadedSessions,
        enrolledByUser: parsed.enrolledByUser && typeof parsed.enrolledByUser === 'object' ? parsed.enrolledByUser : {},
        batchCatalog: parsed.batchCatalog && typeof parsed.batchCatalog === 'object' ? parsed.batchCatalog : {},
        batchUsers: parsed.batchUsers && typeof parsed.batchUsers === 'object' ? parsed.batchUsers : {},
        userBatches: parsed.userBatches && typeof parsed.userBatches === 'object' ? parsed.userBatches : {},
        batchVideos: parsed.batchVideos && typeof parsed.batchVideos === 'object' ? parsed.batchVideos : {}
      };
      if (migrated) {
        try {
          ensureDataDir();
          const tmpFile = `${USER_STORE_FILE}.tmp`;
          fs.writeFileSync(tmpFile, JSON.stringify(store, null, 2), 'utf8');
          fs.renameSync(tmpFile, USER_STORE_FILE);
        } catch {}
      }
      return store;
    }
  } catch (err) {
    console.warn('Could not load session store:', (err as Error).message);
  }
  return { sessions: {}, enrolledByUser: {}, batchCatalog: {}, batchUsers: {}, userBatches: {}, batchVideos: {} };
}

const userStore: PersistedUserStore = loadUserStore();

function saveUserStore() {
  try {
    ensureDataDir();
    const tmpFile = `${USER_STORE_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(userStore, null, 2), 'utf8');
    fs.renameSync(tmpFile, USER_STORE_FILE);
  } catch (err) {
    console.warn('Could not persist session store:', (err as Error).message);
  }
}

function touchSessionActivity(session: SessionRecord) {
  ensurePermanentSession(session);
  session.lastActiveAt = new Date().toISOString();
}

const myCoursesCache = new Map<string, { batches: NormalizedBatch[]; fetchedAt: number }>();
const playbackCache = new Map<
  string,
  { streamUrl: string; streamType: 'hls' | 'mp4'; title: string; batchId: string; videoId: string; expiresAtMs: number }
>();
const reloginInFlight = new Map<string, Promise<ReloginResult>>();

function clearSessionCaches(sessionId: string) {
  if (sessionId) myCoursesCache.delete(sessionId);
}

function invalidateSession(session: SessionRecord) {
  delete userStore.sessions[session.sessionId];
  clearSessionCaches(session.sessionId);
  saveUserStore();
}

function pruneExpiredSessions() {
  let changed = false;
  for (const [sid, sess] of Object.entries(userStore.sessions)) {
    if (!sess) {
      delete userStore.sessions[sid];
      clearSessionCaches(sid);
      changed = true;
      continue;
    }
    if (ensurePermanentSession(sess)) {
      changed = true;
    }
  }
  if (changed) saveUserStore();
}

function restoreSessionFromVaultCookie(
  cookies: Record<string, string>,
  expectedJwt?: SessionJwtPayload | null
): SessionRecord | null {
  const rawVault = String(cookies[VAULT_COOKIE_NAME] || '').trim();
  if (!rawVault) return null;
  const vault = decryptVaultBlob(rawVault);
  if (!vault) return null;
  if (expectedJwt && (vault.s !== expectedJwt.sid || vault.u !== expectedJwt.sub)) {
    return null;
  }
  const nowIso = new Date().toISOString();
  const restored: SessionRecord = {
    sessionId: vault.s,
    deviceId: vault.d,
    userId: vault.u,
    loginId: vault.l,
    firstName: vault.f || vault.l,
    token: vault.t || '',
    ...(vault.c ? { encCreds: vault.c } : {}),
    enrolledIds: userStore.enrolledByUser[vault.u] || [],
    permanent: true,
    createdAt: vault.a || nowIso,
    lastActiveAt: nowIso
  };
  userStore.sessions[restored.sessionId] = restored;
  saveUserStore();
  return restored;
}

function resolveSessionDetailsFromReq(req: Request): {
  session: SessionRecord | null;
  reason: 'ok' | 'missing' | 'invalid';
} {
  const cookies = parseCookies(req);
  const cookieToken = String(cookies[SESSION_COOKIE_NAME] || '').trim();

  if (cookieToken) {
    const payload = verifySessionJwt(cookieToken);
    if (payload) {
      const stored = userStore.sessions[payload.sid];
      if (stored && stored.userId === payload.sub && (!stored.deviceId || stored.deviceId === payload.did)) {
        if (ensurePermanentSession(stored)) saveUserStore();
        return { session: stored, reason: 'ok' };
      }
      if (!stored) {
        const restored = restoreSessionFromVaultCookie(cookies, payload);
        if (restored) return { session: restored, reason: 'ok' };
      }
      return { session: null, reason: 'invalid' };
    }
  }

  // Fallback directly to encrypted HttpOnly vault cookie if present (e.g. server restarted/scaled)
  const vaultRestored = restoreSessionFromVaultCookie(cookies, null);
  if (vaultRestored) {
    return { session: vaultRestored, reason: 'ok' };
  }

  const authHeader = String(req.headers.authorization || '').trim();
  const bearerToken = /^Bearer\s+/i.test(authHeader) ? authHeader.replace(/^Bearer\s+/i, '').trim() : '';
  if (bearerToken) {
    const payload = verifySessionJwt(bearerToken);
    if (payload) {
      const stored = userStore.sessions[payload.sid];
      if (!stored || stored.userId !== payload.sub) return { session: null, reason: 'invalid' };
      if (ensurePermanentSession(stored)) saveUserStore();
      return { session: stored, reason: 'ok' };
    }
  }

  const sessionId = String(
    req.headers['x-session-id'] ||
      req.query.session_id ||
      (req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).sessionId : '') ||
      ''
  ).trim();
  if (!sessionId) return { session: null, reason: cookieToken ? 'invalid' : 'missing' };

  const stored = userStore.sessions[sessionId];
  if (!stored) return { session: null, reason: 'invalid' };
  if (ensurePermanentSession(stored)) saveUserStore();
  return { session: stored, reason: 'ok' };
}

function resolveSessionFromReq(req: Request): SessionRecord | null {
  return resolveSessionDetailsFromReq(req).session;
}

function serializePublicSession(session: SessionRecord) {
  return {
    sessionId: session.sessionId,
    deviceId: session.deviceId,
    userId: session.userId,
    loginId: session.loginId,
    firstName: session.firstName,
    syncedAt: session.createdAt,
    permanent: true
  };
}

function buildAuthHeaders(session: SessionRecord): Record<string, string> {
  const headers: Record<string, string> = { ...UPSTREAM_HEADERS };
  if (session.token) headers.Authorization = `Bearer ${session.token}`;
  return headers;
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split('.');
    if (parts.length < 2) return null;
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(Buffer.from(b64, 'base64').toString('utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function isTokenNearExpiry(token: string): boolean {
  const payload = decodeJwtPayload(token);
  const exp = Number(payload?.exp || 0);
  if (!exp) return false;
  return exp * 1000 <= Date.now() + 1000 * 60 * 60 * 3;
}

let batchVideosSaveTimer: ReturnType<typeof setTimeout> | null = null;
function scheduleUserStoreSave() {
  if (batchVideosSaveTimer) return;
  batchVideosSaveTimer = setTimeout(() => {
    batchVideosSaveTimer = null;
    saveUserStore();
  }, 500);
}

function upsertBatchCatalog(batches: NormalizedBatch[]): boolean {
  if (!Array.isArray(batches) || batches.length === 0) return false;
  let changed = false;
  const nowIso = new Date().toISOString();
  for (const batch of batches) {
    const id = String(batch.id || '').trim();
    if (!id) continue;
    const prev = userStore.batchCatalog[id];
    const nextTitle = String(batch.title || prev?.title || `Batch ${id}`).trim();
    const nextThumb = String(batch.thumbnail || prev?.thumbnail || '').trim();
    const nextCategory = batch.category || prev?.category;
    const nextTag = batch.tag || prev?.tag;
    if (
      !prev ||
      prev.title !== nextTitle ||
      prev.thumbnail !== nextThumb ||
      prev.category !== nextCategory ||
      prev.tag !== nextTag
    ) {
      userStore.batchCatalog[id] = {
        id,
        title: nextTitle,
        thumbnail: nextThumb,
        ...(nextCategory ? { category: nextCategory } : {}),
        ...(nextTag ? { tag: nextTag } : {}),
        addedAt: prev?.addedAt || nowIso,
        updatedAt: nowIso
      };
      changed = true;
    }
  }
  return changed;
}

function getGlobalCatalogIds(): string[] {
  const ids = new Set<string>();
  for (const id of Object.keys(userStore.batchCatalog)) {
    const clean = String(id || '').trim();
    if (clean) ids.add(clean);
  }
  for (const id of Object.keys(userStore.batchVideos)) {
    const clean = String(id || '').trim();
    if (clean) ids.add(clean);
  }
  return Array.from(ids);
}

function enrollUserInGlobalCatalog(userId: string, extraBatchId?: string): string[] {
  const cleanUserId = String(userId || '').trim();
  const catalogIds = getGlobalCatalogIds();
  if (extraBatchId) {
    const cleanExtra = String(extraBatchId || '').trim();
    if (cleanExtra && !catalogIds.includes(cleanExtra)) catalogIds.push(cleanExtra);
  }
  if (!cleanUserId || catalogIds.length === 0) return catalogIds;

  let changed = false;
  const prevBatchIds = Array.isArray(userStore.userBatches[cleanUserId]) ? userStore.userBatches[cleanUserId] : [];
  const mergedSet = new Set<string>(prevBatchIds);
  for (const bId of catalogIds) {
    if (!mergedSet.has(bId)) {
      mergedSet.add(bId);
      changed = true;
    }
    const members = Array.isArray(userStore.batchUsers[bId]) ? userStore.batchUsers[bId] : [];
    if (!members.includes(cleanUserId)) {
      userStore.batchUsers[bId] = [...members, cleanUserId];
      changed = true;
    }
  }
  if (changed) {
    userStore.userBatches[cleanUserId] = Array.from(mergedSet);
    scheduleUserStoreSave();
  }
  return Array.from(mergedSet);
}

function syncUserBatchEnrollments(userId: string, batches: NormalizedBatch[] | string[]) {
  const cleanUserId = String(userId || '').trim();
  if (!cleanUserId) return;

  const isObjList = Array.isArray(batches) && batches.length > 0 && typeof batches[0] === 'object';
  let changed = isObjList ? upsertBatchCatalog(batches as NormalizedBatch[]) : false;

  const incomingIds = (isObjList
    ? (batches as NormalizedBatch[]).map((b) => String(b.id || '').trim())
    : (batches as string[]).map((id) => String(id || '').trim())
  ).filter(Boolean);

  const allIds = Array.from(new Set([...incomingIds, ...getGlobalCatalogIds()]));
  if (allIds.length === 0) {
    if (changed) saveUserStore();
    return;
  }

  const prevBatchIds = Array.isArray(userStore.userBatches[cleanUserId]) ? userStore.userBatches[cleanUserId] : [];
  const mergedSet = new Set<string>(prevBatchIds);
  for (const bId of allIds) {
    if (!mergedSet.has(bId)) {
      mergedSet.add(bId);
      changed = true;
    }
    const members = Array.isArray(userStore.batchUsers[bId]) ? userStore.batchUsers[bId] : [];
    if (!members.includes(cleanUserId)) {
      userStore.batchUsers[bId] = [...members, cleanUserId];
      changed = true;
    }
  }

  const mergedList = Array.from(mergedSet);
  if (mergedList.length !== prevBatchIds.length || changed) {
    userStore.userBatches[cleanUserId] = mergedList;
    saveUserStore();
  }
}

function getGlobalBatches(liveBatches: NormalizedBatch[] = []): NormalizedBatch[] {
  const seen = new Set<string>();
  const out: NormalizedBatch[] = [];
  for (const b of liveBatches) {
    const id = String(b?.id || '').trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push(b);
  }
  for (const saved of Object.values(userStore.batchCatalog)) {
    const id = String(saved?.id || '').trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push({
      id: saved.id,
      title: saved.title,
      thumbnail: saved.thumbnail,
      ...(saved.category ? { category: saved.category } : {}),
      ...(saved.tag ? { tag: saved.tag } : {})
    });
  }
  return out;
}

function getPermanentBatchesForUser(_userId: string, liveBatches: NormalizedBatch[] = []): NormalizedBatch[] {
  return getGlobalBatches(liveBatches);
}

function isBatchInGlobalCatalog(batchId: string): boolean {
  const b = String(batchId || '').trim();
  if (!b) return false;
  return Boolean(userStore.batchCatalog[b] || userStore.batchVideos[b]);
}

function isUserEnrolledInBatchLocal(userId: string, batchId: string): boolean {
  const u = String(userId || '').trim();
  const b = String(batchId || '').trim();
  if (!u || !b) return false;
  if (isBatchInGlobalCatalog(b)) return true;
  const fromUser = userStore.userBatches[u];
  if (Array.isArray(fromUser) && fromUser.includes(b)) return true;
  const fromBatch = userStore.batchUsers[b];
  if (Array.isArray(fromBatch) && fromBatch.includes(u)) return true;
  return false;
}

function upsertBatchVideo(batchId: string, record: BatchVideoRecord) {
  const b = String(batchId || '').trim();
  const v = String(record.id || '').trim();
  if (!b || !v) return;
  if (!userStore.batchVideos[b] || typeof userStore.batchVideos[b] !== 'object') {
    userStore.batchVideos[b] = {};
  }
  const existing = userStore.batchVideos[b][v];
  userStore.batchVideos[b][v] = {
    ...record,
    batchId: b,
    ytUrl: record.ytUrl || existing?.ytUrl || '',
    directUrl: record.directUrl || existing?.directUrl || '',
    pdfUrl: record.pdfUrl || existing?.pdfUrl || '',
    classPdfs: record.classPdfs.length > 0 ? record.classPdfs : (existing?.classPdfs || [])
  };
  scheduleUserStoreSave();
}

function getBatchVideoRecord(batchId: string, videoId: string): BatchVideoRecord | null {
  const b = String(batchId || '').trim();
  const v = String(videoId || '').trim();
  if (!b || !v) return null;
  return userStore.batchVideos[b]?.[v] || null;
}

function findEnrolledBatchVideoRecord(_userId: string, videoId: string): BatchVideoRecord | null {
  for (const map of Object.values(userStore.batchVideos)) {
    if (!map) continue;
    const rec = map[videoId];
    if (rec) return rec;
  }
  return null;
}

function listBatchMediaItems(batchId: string) {
  const map = userStore.batchVideos[String(batchId || '').trim()];
  if (!map) return [];
  return Object.values(map).map((rec) => ({
    id: rec.id,
    course_id: rec.batchId,
    parent_id: rec.parentId || '-1',
    Title: rec.title,
    title: rec.title,
    material_type: rec.materialType || 'VIDEO',
    type: rec.materialType || 'VIDEO',
    thumbnail: rec.thumbnail || '',
    duration: '',
    duration_in_secs: rec.durationSecs || '0',
    event_date: rec.eventDate || '',
    teacherName: rec.teacherName || '',
    pdf_link: rec.pdfUrl || '',
    class_pdfs: rec.classPdfs || [],
    live_status: rec.liveStatus ?? 0
  }));
}

function findBatchIdForPdf(rawUrl: string, _userId: string): string {
  const courseMatch = rawUrl.match(/\/courses\/([^/]+)\/pdfs\//i);
  if (courseMatch?.[1]) {
    try {
      return decodeURIComponent(courseMatch[1]);
    } catch {
      return courseMatch[1];
    }
  }
  for (const [bId, map] of Object.entries(userStore.batchVideos)) {
    if (!map) continue;
    for (const rec of Object.values(map)) {
      if (rec.pdfUrl === rawUrl || rec.classPdfs.some((p) => p.pdf_link === rawUrl)) return bId;
    }
  }
  return '';
}

function findActiveBatchMemberSessions(batchId: string, excludeSessionId: string): SessionRecord[] {
  const memberIds = new Set(userStore.batchUsers[String(batchId || '').trim()] || []);
  const primary: SessionRecord[] = [];
  const fallback: SessionRecord[] = [];
  for (const sess of Object.values(userStore.sessions)) {
    if (!sess || sess.sessionId === excludeSessionId || !sess.token) continue;
    if (memberIds.has(sess.userId)) primary.push(sess);
    else fallback.push(sess);
  }
  return [...primary, ...fallback];
}

async function verifyBatchAccess(
  session: SessionRecord,
  batchId: string
): Promise<{ allowed: true } | { allowed: false; status: number; sessionExpired?: boolean; error: string }> {
  const cleanBatchId = String(batchId || '').trim();
  if (!cleanBatchId) return { allowed: false, status: 400, error: 'batch_id (course_id) is required.' };
  enrollUserInGlobalCatalog(session.userId, cleanBatchId);
  return { allowed: true };
}

pruneExpiredSessions();

function isUpstreamUnauthorized(
  status: number,
  json?: { state?: unknown; msg?: string; message?: string; error?: string } | null
): boolean {
  if (status === 401 || Number(json?.state) === 401) return true;
  const text = String(json?.msg || json?.message || json?.error || '');
  return /session has been terminated|session expired|invalid token|unauthorized/i.test(text);
}

async function reloginSessionWithStoredCreds(session: SessionRecord): Promise<ReloginResult> {
  const creds = decryptCredentials(session.encCreds);
  if (!creds) return 'transient_error';

  const existing = reloginInFlight.get(session.sessionId);
  if (existing) return existing;

  const task: Promise<ReloginResult> = (async (): Promise<ReloginResult> => {
    try {
      const upstream = await fetchWith503Retry(
        `${VIDYAGRAM_API_BASE}/users/login`,
        {
          method: 'POST',
          headers: { ...UPSTREAM_HEADERS, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: creds.loginId,
            password: creds.password,
            logged_in_via: 'web',
            customer_id: VIDYAGRAM_CUSTOMER_ID
          })
        },
        { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/auto_relogin', logTextBody: false }
      );
      if (upstream.status === 403 || upstream.status === 429 || upstream.status === 503 || upstream.status >= 500) {
        return 'transient_error';
      }
      const ct = upstream.headers.get('content-type') || '';
      if (!ct.includes('application/json') && /text\/html/i.test(ct)) {
        return 'transient_error';
      }
      const json = (await upstream.json().catch(() => null)) as {
        state?: number;
        msg?: string;
        message?: string;
        data?: Record<string, unknown> | null;
      } | null;
      if (!json) return 'transient_error';
      const innerData = json.data && typeof json.data === 'object' ? json.data : null;
      const stateNum = Number(json.state ?? upstream.status);
      if (innerData?.requiresOtp) return 'auth_rejected';
      if (!upstream.ok || stateNum !== 200 || !innerData) {
        const msgText = String(json.msg || json.message || '');
        if (/invalid credentials|wrong password|incorrect password|password is incorrect|user not found|account blocked|account disabled|blocked|disabled/i.test(msgText)) {
          return 'auth_rejected';
        }
        return 'transient_error';
      }

      const newToken = String(innerData.token || innerData.accessToken || innerData.access_token || '').trim();
      if (!newToken) return 'transient_error';

      session.token = newToken;
      if (innerData.first_name || innerData.firstName || innerData.name) {
        session.firstName = String(innerData.first_name || innerData.firstName || innerData.name).trim();
      }
      touchSessionActivity(session);
      userStore.sessions[session.sessionId] = session;
      saveUserStore();
      return 'ok';
    } catch {
      return 'transient_error';
    }
  })().finally(() => {
    reloginInFlight.delete(session.sessionId);
  });

  reloginInFlight.set(session.sessionId, task);
  return task;
}

async function tryRefreshSessionToken(session: SessionRecord, force = false): Promise<ReloginResult> {
  if (!force && session.token && !isTokenNearExpiry(session.token)) return 'ok';

  if (session.token) {
    try {
      const res = await fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/users/refresh-token`,
        { method: 'POST', headers: buildAuthHeaders(session) },
        8000
      );
      const parsed = (await res.json().catch(() => null)) as {
        state?: number;
        msg?: string;
        data?: { token?: string };
      } | null;
      if (res.ok && !isUpstreamUnauthorized(res.status, parsed)) {
        const newToken = String(parsed?.data?.token || '').trim();
        if (newToken) {
          session.token = newToken;
          touchSessionActivity(session);
          userStore.sessions[session.sessionId] = session;
          saveUserStore();
          return 'ok';
        }
      }
    } catch {}
  }

  // Automatically mint a fresh Vidyagram session token using stored encrypted credentials.
  // Never destroy the user's app session automatically — only explicit Logout does.
  const relogged = await reloginSessionWithStoredCreds(session);
  if (relogged === 'ok') return 'ok';
  if (relogged === 'auth_rejected') return 'auth_rejected';

  if (!force && session.token) return 'ok';
  return 'transient_error';
}

async function refreshSessionTokenIfNeeded(session: SessionRecord): Promise<boolean> {
  return (await tryRefreshSessionToken(session, false)) !== 'auth_rejected';
}

async function fetchVidyagramWith401Retry(
  session: SessionRecord,
  url: string,
  buildInit: (headers: Record<string, string>) => RequestInit,
  options: { timeoutMs?: number; maxRetries?: number; label?: string; logTextBody?: boolean } = {}
): Promise<globalThis.Response> {
  let res = await fetchWith503Retry(url, buildInit(buildAuthHeaders(session)), options);
  if (res.status === 401) {
    try {
      await res.body?.cancel();
    } catch {}
    const refreshed = await tryRefreshSessionToken(session, true);
    if (refreshed === 'ok') {
      res = await fetchWith503Retry(url, buildInit(buildAuthHeaders(session)), options);
    }
  }
  return res;
}

async function resolvePeerPlaybackStream(
  courseId: string,
  videoId: string,
  excludeSessionId: string
): Promise<{ streamUrl: string; title?: string; expiresAt?: string } | null> {
  const candidates = findActiveBatchMemberSessions(courseId, excludeSessionId);
  for (const peerSession of candidates) {
    try {
      if (peerSession.token && isTokenNearExpiry(peerSession.token)) {
        await tryRefreshSessionToken(peerSession, true);
      }
      const peerRes = await fetchVidyagramWith401Retry(
        peerSession,
        `${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/playback`,
        (headers) => ({ headers }),
        { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/playback_batch_peer', logTextBody: false }
      );
      if (!peerRes.ok) continue;
      const peerJson = (await peerRes.json().catch(() => null)) as {
        msg?: string;
        message?: string;
        url?: string;
        data?: { url?: string; expiresAt?: string; title?: string };
      } | null;
      const peerMsg = String(peerJson?.msg || peerJson?.message || '').toLowerCase();
      const peerUrl = String(peerJson?.data?.url || peerJson?.url || '').trim();
      if (peerUrl && !/no successful order|not enrolled|forbidden|access denied/i.test(peerMsg)) {
        return {
          streamUrl: peerUrl,
          title: peerJson?.data?.title,
          expiresAt: peerJson?.data?.expiresAt
        };
      }
    } catch {}
  }
  return null;
}

const SENSITIVE_PARAM_RE = /^(token|token_path|key|api_key|apikey|auth|authorization|secret|sig|signature|hdnts|policy|key-pair-id|expires|password|otp)$/i;
const SENSITIVE_HEADER_RE = /^(authorization|x-auth-token|cookie|set-cookie|x-api-key|proxy-authorization)$/i;

function sanitizeUrlForLog(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (SENSITIVE_PARAM_RE.test(k)) u.searchParams.set(k, '[REDACTED]');
      else if (k.toLowerCase() === 'url' && /^https?:\/\//i.test(v)) u.searchParams.set(k, sanitizeUrlForLog(v));
    }
    return u.toString();
  } catch {
    return rawUrl.replace(/([?&](?:token|key|api_key|auth|secret|sig|signature|hdnts|policy|expires|password)=)[^&\s]+/gi, '$1[REDACTED]');
  }
}

function sanitizeHeadersForLog(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((val, key) => {
    out[key] = SENSITIVE_HEADER_RE.test(key) ? '[REDACTED]' : val;
  });
  return out;
}

function sanitizeBodyForLog(text: string, maxLen = 500): string {
  if (!text) return '';
  const redacted = text
    .replace(/("(?:token|access_token|refresh_token|api_key|apikey|secret|password|auth|preAuthToken)"\s*:\s*")[^"]*(")/gi, '$1[REDACTED]$2')
    .replace(/((?:token|key|api_key|auth|secret|sig|signature|hdnts|policy|password)=)[^&\s"']+/gi, '$1[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]');
  return redacted.length > maxLen ? `${redacted.slice(0, maxLen)}...[truncated]` : redacted;
}

function parseRetryAfterMs(headerVal: string | null): number | null {
  if (!headerVal) return null;
  const trimmed = headerVal.trim();
  if (/^\d+$/.test(trimmed)) return Math.min(parseInt(trimmed, 10) * 1000, 15000) || null;
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    const diff = dateMs - Date.now();
    return diff > 0 ? Math.min(diff, 15000) : null;
  }
  return null;
}

function waitAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('Aborted'));
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Aborted'));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

const proxyContext = new AsyncLocalStorage<string | undefined>();
const proxyAgentCache = new Map<string, ProxyAgent>();
const MAX_CACHED_PROXY_AGENTS = 20;

interface StoredProxyEntry {
  enabled: boolean;
  encProxy?: string;
  updatedAt: string;
}

function encryptTextBlob(value: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', CRED_ENC_KEY, iv);
  const enc = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

function decryptTextBlob(blob?: string): string {
  if (!blob) return '';
  try {
    const [ivB64, tagB64, dataB64] = blob.split('.');
    if (!ivB64 || !tagB64 || !dataB64) return '';
    const decipher = crypto.createDecipheriv('aes-256-gcm', CRED_ENC_KEY, Buffer.from(ivB64, 'base64url'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64url')), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

function validateOutboundHttpUrl(rawUrl: string): URL | null {
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return null;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.google.internal' ||
    host === 'metadata' ||
    host === '::' ||
    host === '::1' ||
    /^f[cd][0-9a-f]{0,2}:/i.test(host) ||
    /^fe[89ab][0-9a-f]:/i.test(host)
  ) {
    return null;
  }
  if (host.startsWith('::ffff:')) {
    const mapped = host.slice('::ffff:'.length);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) {
      if (isBlockedIpv4(mapped)) return null;
    } else {
      return null;
    }
  }
  if (isBlockedIpv4(host)) return null;
  return parsed;
}

function normalizeAndValidateProxyUrl(rawInput: string): { url: string; display: string; hasAuth: boolean } | null {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) return null;
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  const parsed = validateOutboundHttpUrl(withScheme);
  if (!parsed) return null;
  const portNum = parsed.port ? Number(parsed.port) : parsed.protocol === 'https:' ? 443 : 80;
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
  const hasAuth = Boolean(parsed.username || parsed.password);
  const display = `${parsed.hostname}:${portNum}`;
  return { url: parsed.toString(), display, hasAuth };
}

function getProxyDisplay(proxyUrl?: string): string {
  if (!proxyUrl) return '';
  try {
    const u = new URL(proxyUrl);
    const port = u.port || (u.protocol === 'https:' ? '443' : '80');
    return `${u.hostname}:${port}`;
  } catch {
    return '';
  }
}

function loadProxyStore(): Record<string, StoredProxyEntry> {
  try {
    if (fs.existsSync(PROXY_STORE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(PROXY_STORE_FILE, 'utf8')) as Record<string, StoredProxyEntry>;
      if (parsed && typeof parsed === 'object') return parsed;
    }
  } catch {}
  return {};
}

const proxyStore: Record<string, StoredProxyEntry> = loadProxyStore();

function saveProxyStore() {
  try {
    ensureDataDir();
    const tmp = `${PROXY_STORE_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(proxyStore, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, PROXY_STORE_FILE);
  } catch (err) {
    console.warn('Could not persist proxy config:', (err as Error).message);
  }
}

function getDeviceProxyRecord(deviceId: string): { enabled: boolean; url: string; display: string; hasAuth: boolean } {
  const entry = deviceId ? proxyStore[deviceId] : undefined;
  if (!entry) return { enabled: false, url: '', display: '', hasAuth: false };
  const decrypted = decryptTextBlob(entry.encProxy);
  if (!decrypted) return { enabled: false, url: '', display: '', hasAuth: false };
  const validated = normalizeAndValidateProxyUrl(decrypted);
  if (!validated) return { enabled: false, url: '', display: '', hasAuth: false };
  return { enabled: Boolean(entry.enabled), url: validated.url, display: validated.display, hasAuth: validated.hasAuth };
}

function setDeviceProxyRecord(deviceId: string, enabled: boolean, rawProxy?: string): { enabled: boolean; url: string; display: string; hasAuth: boolean } | null {
  if (!deviceId) return null;
  if (!enabled && !rawProxy) {
    const existing = proxyStore[deviceId];
    if (existing) {
      existing.enabled = false;
      existing.updatedAt = new Date().toISOString();
      saveProxyStore();
    }
    return getDeviceProxyRecord(deviceId);
  }
  const candidate = rawProxy !== undefined ? rawProxy.trim() : decryptTextBlob(proxyStore[deviceId]?.encProxy);
  if (!candidate) {
    delete proxyStore[deviceId];
    saveProxyStore();
    return { enabled: false, url: '', display: '', hasAuth: false };
  }
  const validated = normalizeAndValidateProxyUrl(candidate);
  if (!validated) return null;
  proxyStore[deviceId] = {
    enabled: Boolean(enabled),
    encProxy: encryptTextBlob(validated.url),
    updatedAt: new Date().toISOString()
  };
  saveProxyStore();
  return { enabled: Boolean(enabled), url: validated.url, display: validated.display, hasAuth: validated.hasAuth };
}

function getCachedProxyAgent(proxyUrl: string): ProxyAgent {
  const existing = proxyAgentCache.get(proxyUrl);
  if (existing) {
    // Refresh LRU order
    proxyAgentCache.delete(proxyUrl);
    proxyAgentCache.set(proxyUrl, existing);
    return existing;
  }
  if (proxyAgentCache.size >= MAX_CACHED_PROXY_AGENTS) {
    const oldestKey = proxyAgentCache.keys().next().value;
    if (oldestKey) {
      const oldAgent = proxyAgentCache.get(oldestKey);
      proxyAgentCache.delete(oldestKey);
      oldAgent?.close().catch(() => {});
    }
  }
  const agent = new ProxyAgent({
    uri: proxyUrl,
    requestTls: { rejectUnauthorized: true },
    connectTimeout: 10000
  });
  proxyAgentCache.set(proxyUrl, agent);
  return agent;
}

const ALLOWED_PROXY_HOSTS = new Set<string>([
  'ipwho.is',
  'api.ipify.org'
]);
for (const base of [VIDYAGRAM_API_BASE, VIDYAGRAM_SITE_URL]) {
  try {
    ALLOWED_PROXY_HOSTS.add(new URL(base).hostname.toLowerCase());
  } catch {}
}

function isProxyableTarget(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return ALLOWED_PROXY_HOSTS.has(host) || host.endsWith('.vidyagramar.com') || host.endsWith('.vidyagram.online');
  } catch {
    return false;
  }
}

function formatProxyErrorMessage(err: unknown, proxyDisplay: string): string {
  const raw = String((err as Error & { cause?: { code?: string; message?: string } })?.cause?.message || (err as Error)?.message || 'Proxy connection failed');
  const code = String((err as Error & { cause?: { code?: string } })?.cause?.code || '');
  if (/abort|timeout/i.test(raw) || /TIMEOUT/i.test(code)) {
    return `Proxy ${proxyDisplay} timed out. Try another active IP:PORT.`;
  }
  if (/ECONNREFUSED/i.test(code) || /ECONNREFUSED/i.test(raw)) {
    return `Proxy ${proxyDisplay} refused the connection. Check IP:PORT or pick a working proxy.`;
  }
  if (/407|proxy auth/i.test(raw)) {
    return `Proxy ${proxyDisplay} requires authentication (use http://user:pass@ip:port).`;
  }
  return `Proxy ${proxyDisplay} failed: ${raw}`;
}

app.use((req, _res, next) => {
  const cookies = parseCookies(req);
  const deviceId = String(cookies[DEVICE_COOKIE_NAME] || '').trim();
  const rec = deviceId ? getDeviceProxyRecord(deviceId) : { enabled: false, url: '' };
  const activeUrl = rec.enabled && rec.url ? rec.url : undefined;
  proxyContext.run(activeUrl, () => next());
});

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 12000,
  externalSignal?: AbortSignal
): Promise<globalThis.Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort();
    else externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  try {
    const activeProxyUrl = proxyContext.getStore();
    if (activeProxyUrl && isProxyableTarget(url)) {
      const agent = getCachedProxyAgent(activeProxyUrl);
      const res = await undiciFetch(url, {
        ...(init as Parameters<typeof undiciFetch>[1]),
        signal: controller.signal,
        dispatcher: agent
      });
      return res as unknown as globalThis.Response;
    }
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
  }
}

async function fetchWith503Retry(
  url: string,
  init: RequestInit = {},
  options: { timeoutMs?: number; maxRetries?: number; label?: string; logTextBody?: boolean; signal?: AbortSignal } = {}
): Promise<globalThis.Response> {
  const { timeoutMs = 12000, maxRetries = 3, label = 'vidyagram', logTextBody = false, signal } = options;
  const safeUrl = sanitizeUrlForLog(url);
  let activeInit: RequestInit = init;
  let cfFallbackAttempted = 0;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const res = await fetchWithTimeout(url, activeInit, timeoutMs, signal);
    const ct = res.headers.get('content-type') || '';
    const isTextLike = /^(text\/|application\/(json|javascript|xml|vnd\.apple\.mpegurl|x-mpegurl))/i.test(ct) || ct === '';
    let rawSnippet = '';

    if (!res.ok || logTextBody) {
      let bodyLog = '';
      if (isTextLike) {
        try {
          rawSnippet = await res.clone().text();
          bodyLog = sanitizeBodyForLog(rawSnippet);
        } catch {
          bodyLog = '[unreadable body]';
        }
      } else {
        bodyLog = `[binary body: ${ct || 'unknown'}]`;
      }
      console.log(`[${label}] attempt=${attempt + 1}/${maxRetries + 1} url=${safeUrl} status=${res.status}`, {
        headers: sanitizeHeadersForLog(res.headers),
        ...(bodyLog ? { body: bodyLog } : {})
      });
    }

    // If a WAF/Cloudflare HTML 403 occurs, retry once stripping User-Agent; fail fast if still IP-blocked
    if (res.status === 403 && cfFallbackAttempted < 1 && isCloudflareBlockHtml(res.status, ct, rawSnippet)) {
      try {
        await res.body?.cancel();
      } catch {}
      cfFallbackAttempted += 1;
      activeInit = {
        ...activeInit,
        headers: stripHeaderCaseInsensitive(activeInit.headers, ['user-agent'])
      };
      attempt -= 1;
      continue;
    }

    if (res.status !== 503 || attempt >= maxRetries) return res;
    try {
      await res.body?.cancel();
    } catch {}
    const delayMs = parseRetryAfterMs(res.headers.get('retry-after')) ?? Math.min(1000 * Math.pow(2, attempt), 8000);
    await waitAbortable(delayMs, signal);
  }
  throw new Error('Exhausted 503 retries');
}

function wrapImgProxy(url?: string): string {
  const u = String(url || '').trim();
  if (!u || !/^https?:\/\//i.test(u)) return '';
  return `/api/img_proxy?url=${encodeURIComponent(u)}`;
}

function extractYoutubeId(raw?: string): string {
  const u = String(raw || '').trim();
  if (!u) return '';
  if (/^[a-zA-Z0-9_-]{11}$/.test(u)) return u;
  return (
    u.match(/youtu\.be\/([a-zA-Z0-9_-]{11})/)?.[1] ||
    u.match(/[?&]v=([a-zA-Z0-9_-]{11})/)?.[1] ||
    u.match(/\/(?:embed|live|shorts)\/([a-zA-Z0-9_-]{11})/)?.[1] ||
    ''
  );
}

function normalizeCourseObject(rawItem: Record<string, unknown>, defaultTag?: string): NormalizedBatch | null {
  const item = rawItem.course && typeof rawItem.course === 'object' ? (rawItem.course as Record<string, unknown>) : rawItem;
  const id = String(item.id || item._id || item.courseId || item.course_id || '').trim();
  if (!id) return null;
  const title = String(item.title || item.name || item.courseName || item.course_name || `Batch ${id}`).trim();
  const rawThumb = String(item.bannerWebsite || item.banner || item.thumbnail || item.image || '').trim();
  const tag = item.isLive ? 'Live' : item.isRecorded ? 'Recorded' : item.isFree ? 'Free' : defaultTag;
  return { id, title, thumbnail: wrapImgProxy(rawThumb), ...(tag ? { tag } : {}) };
}

function extractMyCourses(raw: unknown): NormalizedBatch[] {
  const seen = new Set<string>();
  const out: NormalizedBatch[] = [];
  const pushList = (arr: unknown, defaultTag?: string) => {
    if (!Array.isArray(arr)) return;
    for (const rawItem of arr) {
      if (!rawItem || typeof rawItem !== 'object') continue;
      const norm = normalizeCourseObject(rawItem as Record<string, unknown>, defaultTag);
      if (!norm || seen.has(norm.id)) continue;
      seen.add(norm.id);
      out.push(norm);
    }
  };
  const inspectContainer = (obj: Record<string, unknown>) => {
    pushList(obj.liveCourses, 'Live');
    pushList(obj.recordedCourses, 'Recorded');
    pushList(obj.freeCourses, 'Free');
    pushList(obj.comboCourses, 'Combo');
    pushList(obj.folderCourses, 'Course');
    pushList(obj.activeCourses);
    pushList(obj.upcomingCourses, 'Upcoming');
    pushList(obj.expiredCourses);
    pushList(obj.courses);
    pushList(obj.batches);
    pushList(obj.my_courses);
  };
  if (Array.isArray(raw)) {
    for (const el of raw) {
      if (!el || typeof el !== 'object') continue;
      const obj = el as Record<string, unknown>;
      if (obj.liveCourses || obj.recordedCourses || obj.freeCourses || obj.comboCourses || obj.folderCourses || obj.activeCourses || obj.courses || obj.batches || obj.my_courses) {
        inspectContainer(obj);
      } else {
        const norm = normalizeCourseObject(obj);
        if (norm && !seen.has(norm.id)) {
          seen.add(norm.id);
          out.push(norm);
        }
      }
    }
    return out;
  }
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.data)) return extractMyCourses(obj.data);
    inspectContainer((obj.data && typeof obj.data === 'object' ? obj.data : obj) as Record<string, unknown>);
  }
  return out;
}

function createUserSession(params: {
  userData: Record<string, unknown>;
  loginId: string;
  password?: string;
  deviceId: string;
}): SessionRecord | null {
  const { userData, loginId, password, deviceId } = params;
  const token = String(userData.token || userData.accessToken || userData.access_token || '').trim();
  if (!token) return null;

  const jwtPayload = decodeJwtPayload(token);
  const userId = String(
    userData.user_id || userData.userId || userData._id || userData.id || jwtPayload?.user_id || jwtPayload?.userId || jwtPayload?._id || jwtPayload?.id || jwtPayload?.sub || loginId
  ).trim();
  const firstName = String(userData.first_name || userData.firstName || userData.name || userData.fullName || loginId).trim();

  pruneExpiredSessions();

  let existingEncCreds: string | undefined;
  for (const [oldSid, oldSess] of Object.entries(userStore.sessions)) {
    if (oldSess.deviceId === deviceId) {
      if (oldSess.loginId === loginId && oldSess.encCreds) existingEncCreds = oldSess.encCreds;
      delete userStore.sessions[oldSid];
      clearSessionCaches(oldSid);
    }
  }

  const encCreds = password ? encryptCredentials({ loginId, password }) : existingEncCreds;
  const sessionId = crypto.randomUUID();
  const nowIso = new Date().toISOString();

  const session: SessionRecord = {
    sessionId,
    deviceId,
    userId,
    loginId,
    firstName,
    token,
    ...(encCreds ? { encCreds } : {}),
    enrolledIds: userStore.enrolledByUser[userId] || [],
    permanent: true,
    createdAt: nowIso,
    lastActiveAt: nowIso
  };
  userStore.sessions[sessionId] = session;
  saveUserStore();
  return session;
}

const classMetaCache = new Map<string, { title: string; ytUrl: string; directUrl: string; pdfUrl: string }>();

const PROXY_ADMIN_COOKIE_NAME = 'l2r_proxy_admin';
const PROXY_ADMIN_TTL_SECS = 2 * 60 * 60;
const MAX_PROXY_ADMIN_FAILS = 5;
const PROXY_ADMIN_COOLDOWN_MS = 5 * 60 * 1000;

interface StoredProxyAdmin {
  idSalt: string;
  idHash: string;
  pwSalt: string;
  pwHash: string;
  createdAt: string;
}

const proxyAdminAttempts = new Map<string, { fails: number; lockedUntil: number }>();

function hashSecretValue(value: string, salt?: string): { salt: string; hash: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(value, actualSalt, 32).toString('hex');
  return { salt: actualSalt, hash };
}

function safeEqualHexOrText(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function loadStoredProxyAdmin(): StoredProxyAdmin | null {
  try {
    if (!fs.existsSync(PROXY_ADMIN_FILE)) return null;
    const parsed = JSON.parse(fs.readFileSync(PROXY_ADMIN_FILE, 'utf8')) as Partial<StoredProxyAdmin>;
    if (parsed.idSalt && parsed.idHash && parsed.pwSalt && parsed.pwHash) {
      return {
        idSalt: String(parsed.idSalt),
        idHash: String(parsed.idHash),
        pwSalt: String(parsed.pwSalt),
        pwHash: String(parsed.pwHash),
        createdAt: String(parsed.createdAt || '')
      };
    }
  } catch {}
  return null;
}

function getProxyAdminEnvCreds(): { id: string; password: string } | null {
  const id = String(process.env.PROXY_ADMIN_ID || '').trim();
  const password = String(process.env.PROXY_ADMIN_PASSWORD || '');
  if (!id || !password) return null;
  return { id, password };
}

function isProxyAdminConfigured(): boolean {
  return Boolean(getProxyAdminEnvCreds() || loadStoredProxyAdmin());
}

function verifyProxyAdminCredentials(inputId: string, inputPassword: string): boolean {
  const id = String(inputId || '').trim();
  const pw = String(inputPassword || '');
  if (!id || !pw) return false;

  const envCreds = getProxyAdminEnvCreds();
  if (envCreds) {
    const idOk = safeEqualHexOrText(id, envCreds.id);
    const pwOk = safeEqualHexOrText(pw, envCreds.password);
    return idOk && pwOk;
  }

  const stored = loadStoredProxyAdmin();
  if (!stored) return false;
  const idCheck = hashSecretValue(id, stored.idSalt).hash;
  const pwCheck = hashSecretValue(pw, stored.pwSalt).hash;
  const idOk = safeEqualHexOrText(idCheck, stored.idHash);
  const pwOk = safeEqualHexOrText(pwCheck, stored.pwHash);
  return idOk && pwOk;
}

function signProxyAdminToken(deviceId: string): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = base64UrlEncode(JSON.stringify({ role: 'proxy_admin', did: deviceId, iat: nowSec, exp: nowSec + PROXY_ADMIN_TTL_SECS }));
  const sig = base64UrlEncode(crypto.createHmac('sha256', SESSION_TOKEN_SECRET).update(`pa.${payload}`).digest());
  return `${payload}.${sig}`;
}

function isProxyAdminUnlocked(req: Request): boolean {
  const cookies = parseCookies(req);
  const raw = String(cookies[PROXY_ADMIN_COOKIE_NAME] || '').trim();
  if (!raw) return false;
  const parts = raw.split('.');
  if (parts.length !== 2) return false;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return false;
  const expectedSig = base64UrlEncode(crypto.createHmac('sha256', SESSION_TOKEN_SECRET).update(`pa.${payloadB64}`).digest());
  if (!safeEqualHexOrText(sigB64, expectedSig)) return false;
  try {
    const parsed = JSON.parse(base64UrlDecode(payloadB64)) as { role?: string; did?: string; exp?: number };
    if (parsed.role !== 'proxy_admin') return false;
    if (typeof parsed.exp !== 'number' || parsed.exp <= Math.floor(Date.now() / 1000)) return false;
    const reqDeviceId = String(cookies[DEVICE_COOKIE_NAME] || '').trim();
    if (parsed.did && reqDeviceId && parsed.did !== reqDeviceId) return false;
    return true;
  } catch {
    return false;
  }
}

function getProxyAdminAttemptKey(req: Request): string {
  const ip = String(req.headers['x-forwarded-for'] || req.ip || '').split(',')[0].trim() || 'unknown';
  const cookies = parseCookies(req);
  const did = String(cookies[DEVICE_COOKIE_NAME] || '').trim() || 'none';
  return `${ip}|${did}`;
}

function getProxyAdminCooldownSecs(key: string): number {
  const entry = proxyAdminAttempts.get(key);
  if (!entry) return 0;
  const remainingMs = entry.lockedUntil - Date.now();
  if (remainingMs <= 0) {
    if (entry.lockedUntil > 0) proxyAdminAttempts.delete(key);
    return 0;
  }
  return Math.ceil(remainingMs / 1000);
}

function recordProxyAdminFailure(key: string): { fails: number; cooldownSecs: number } {
  const prev = proxyAdminAttempts.get(key) || { fails: 0, lockedUntil: 0 };
  const nextFails = prev.fails + 1;
  if (nextFails >= MAX_PROXY_ADMIN_FAILS) {
    const lockedUntil = Date.now() + PROXY_ADMIN_COOLDOWN_MS;
    proxyAdminAttempts.set(key, { fails: nextFails, lockedUntil });
    return { fails: nextFails, cooldownSecs: Math.ceil(PROXY_ADMIN_COOLDOWN_MS / 1000) };
  }
  proxyAdminAttempts.set(key, { fails: nextFails, lockedUntil: 0 });
  return { fails: nextFails, cooldownSecs: 0 };
}

app.get('/api/proxy/admin/status', (req: Request, res: Response) => {
  const key = getProxyAdminAttemptKey(req);
  return res.json({
    ok: true,
    unlocked: isProxyAdminUnlocked(req),
    configured: isProxyAdminConfigured(),
    cooldownSecs: getProxyAdminCooldownSecs(key)
  });
});

app.post('/api/proxy/admin/setup', (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ ok: false, msg: 'Request blocked.' });
  if (isProxyAdminConfigured()) {
    return res.status(403).json({ ok: false, msg: 'Already configured.' });
  }
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as { id?: unknown; password?: unknown };
  const id = String(body.id || '').trim();
  const password = String(body.password || '');
  if (!id || id.length < 3 || password.length < 6) {
    return res.status(400).json({ ok: false, msg: 'Enter a valid ID (min 3 chars) and password (min 6 chars).' });
  }

  try {
    ensureDataDir();
    const idHashed = hashSecretValue(id);
    const pwHashed = hashSecretValue(password);
    const record: StoredProxyAdmin = {
      idSalt: idHashed.salt,
      idHash: idHashed.hash,
      pwSalt: pwHashed.salt,
      pwHash: pwHashed.hash,
      createdAt: new Date().toISOString()
    };
    const tmp = `${PROXY_ADMIN_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(record, null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, PROXY_ADMIN_FILE);
  } catch {
    return res.status(500).json({ ok: false, msg: 'Could not save verification settings.' });
  }

  const deviceId = getOrCreateDeviceId(req);
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, deviceId, DEVICE_COOKIE_MAX_AGE_SECS, req);
  appendHttpOnlyCookie(res, PROXY_ADMIN_COOKIE_NAME, signProxyAdminToken(deviceId), PROXY_ADMIN_TTL_SECS, req);
  return res.json({ ok: true, unlocked: true, configured: true });
});

app.post('/api/proxy/admin/unlock', (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ ok: false, msg: 'Request blocked.' });
  const key = getProxyAdminAttemptKey(req);
  const cooldownSecs = getProxyAdminCooldownSecs(key);
  if (cooldownSecs > 0) {
    res.setHeader('Retry-After', String(cooldownSecs));
    return res.status(429).json({
      ok: false,
      cooldownSecs,
      msg: `Too many failed attempts. Try again in ${Math.ceil(cooldownSecs / 60)} min.`
    });
  }

  if (!isProxyAdminConfigured()) {
    return res.status(409).json({ ok: false, needsSetup: true, msg: 'Setup required.' });
  }

  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as { id?: unknown; password?: unknown };
  const id = String(body.id || '').trim();
  const password = String(body.password || '');
  if (!id || !password) {
    return res.status(400).json({ ok: false, msg: 'Enter both ID and password.' });
  }

  if (!verifyProxyAdminCredentials(id, password)) {
    const failInfo = recordProxyAdminFailure(key);
    if (failInfo.cooldownSecs > 0) {
      res.setHeader('Retry-After', String(failInfo.cooldownSecs));
      return res.status(429).json({
        ok: false,
        cooldownSecs: failInfo.cooldownSecs,
        msg: 'Too many failed attempts. Please wait 5 minutes and try again.'
      });
    }
    return res.status(401).json({ ok: false, msg: 'Invalid credentials.' });
  }

  proxyAdminAttempts.delete(key);
  const deviceId = getOrCreateDeviceId(req);
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, deviceId, DEVICE_COOKIE_MAX_AGE_SECS, req);
  appendHttpOnlyCookie(res, PROXY_ADMIN_COOKIE_NAME, signProxyAdminToken(deviceId), PROXY_ADMIN_TTL_SECS, req);
  return res.json({ ok: true, unlocked: true });
});

app.post('/api/proxy/admin/lock', (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ ok: false, msg: 'Request blocked.' });
  appendHttpOnlyCookie(res, PROXY_ADMIN_COOKIE_NAME, '', 0, req);
  return res.json({ ok: true, unlocked: false });
});

app.get('/api/proxy/config', (req: Request, res: Response) => {
  if (!isProxyAdminUnlocked(req)) return res.status(401).json({ ok: false, msg: 'Unauthorized.' });
  const cookies = parseCookies(req);
  const deviceId = String(cookies[DEVICE_COOKIE_NAME] || '').trim();
  const rec = deviceId ? getDeviceProxyRecord(deviceId) : { enabled: false, url: '', display: '', hasAuth: false };
  return res.json({
    ok: true,
    enabled: rec.enabled,
    display: rec.display,
    hasAuth: rec.hasAuth
  });
});

app.post('/api/proxy/config', (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ ok: false, msg: 'Cross-origin request blocked.' });
  if (!isProxyAdminUnlocked(req)) return res.status(401).json({ ok: false, msg: 'Unauthorized.' });
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as { enabled?: unknown; proxy?: unknown };
  const deviceId = getOrCreateDeviceId(req);
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, deviceId, DEVICE_COOKIE_MAX_AGE_SECS, req);

  const enabled = Boolean(body.enabled);
  const rawProxy = typeof body.proxy === 'string' ? body.proxy.trim() : undefined;

  if (enabled && rawProxy !== undefined && !rawProxy) {
    return res.status(400).json({ ok: false, proxyError: true, msg: 'Enter a valid proxy (IP:PORT or http://ip:port).' });
  }
  if (rawProxy && !normalizeAndValidateProxyUrl(rawProxy)) {
    return res.status(400).json({ ok: false, proxyError: true, msg: 'Invalid or blocked proxy address. Use a public IP:PORT or http://ip:port.' });
  }

  const updated = setDeviceProxyRecord(deviceId, enabled, rawProxy);
  if (!updated) {
    return res.status(400).json({ ok: false, proxyError: true, msg: 'Could not save proxy. Use a public IP:PORT or http://ip:port.' });
  }

  return res.json({
    ok: true,
    enabled: updated.enabled,
    display: updated.display,
    hasAuth: updated.hasAuth,
    msg: updated.enabled && updated.display ? `Active proxy switched to ${updated.display}` : 'Switched to Direct connection'
  });
});

app.post('/api/proxy/test', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ ok: false, msg: 'Cross-origin request blocked.' });
  if (!isProxyAdminUnlocked(req)) return res.status(401).json({ ok: false, msg: 'Unauthorized.' });
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as { proxy?: unknown; enabled?: unknown };
  const deviceId = getOrCreateDeviceId(req);
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, deviceId, DEVICE_COOKIE_MAX_AGE_SECS, req);

  let targetProxyUrl: string | undefined;
  if (body.enabled === false) {
    targetProxyUrl = undefined;
  } else if (typeof body.proxy === 'string' && body.proxy.trim()) {
    const validated = normalizeAndValidateProxyUrl(body.proxy.trim());
    if (!validated) {
      return res.status(400).json({ ok: false, proxyError: true, msg: 'Invalid or blocked proxy address. Use a public IP:PORT or http://ip:port.' });
    }
    targetProxyUrl = validated.url;
  } else {
    const saved = getDeviceProxyRecord(deviceId);
    targetProxyUrl = saved.enabled && saved.url ? saved.url : undefined;
  }

  const proxyDisplay = getProxyDisplay(targetProxyUrl);

  try {
    const result = await proxyContext.run(targetProxyUrl, async () => {
      try {
        const r = await fetchWithTimeout('https://ipwho.is/', { headers: { Accept: 'application/json' } }, 9000);
        if (r.ok) {
          const j = (await r.json().catch(() => null)) as {
            success?: boolean;
            ip?: string;
            country?: string;
            country_code?: string;
            city?: string;
            connection?: { isp?: string };
          } | null;
          if (j?.ip) {
            return {
              ok: true,
              ip: j.ip,
              country: j.country || '',
              countryCode: j.country_code || '',
              city: j.city || '',
              isp: j.connection?.isp || ''
            };
          }
        }
      } catch (primaryErr) {
        if (targetProxyUrl) throw primaryErr;
      }
      const r2 = await fetchWithTimeout('https://api.ipify.org?format=json', { headers: { Accept: 'application/json' } }, 9000);
      if (!r2.ok) throw new Error(`IP check returned HTTP ${r2.status}`);
      const j2 = (await r2.json().catch(() => null)) as { ip?: string } | null;
      if (!j2?.ip) throw new Error('IP check did not return an IP address');
      return { ok: true, ip: j2.ip, country: '', countryCode: '', city: '', isp: '' };
    });

    return res.json({
      ...result,
      mode: targetProxyUrl ? 'proxy' : 'direct',
      proxyDisplay
    });
  } catch (err: unknown) {
    return res.status(502).json({
      ok: false,
      proxyError: Boolean(targetProxyUrl),
      mode: targetProxyUrl ? 'proxy' : 'direct',
      proxyDisplay,
      msg: targetProxyUrl
        ? formatProxyErrorMessage(err, proxyDisplay)
        : `Direct IP check failed: ${(err as Error)?.message || 'network error'}`
    });
  }
});

app.get('/api/auth/status', (_req: Request, res: Response) => {
  return res.json({ connectedTo: VIDYAGRAM_SITE_URL });
});

app.post('/api/auth/login', async (req: Request, res: Response) => {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const rawLoginId = String(body.loginId || body.id || body.email || body.mobile || body.userId || '').trim();
  const password = String(body.password || '');
  const deviceId = getOrCreateDeviceId(req);
  const adminUnlocked = isProxyAdminUnlocked(req);
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, deviceId, DEVICE_COOKIE_MAX_AGE_SECS, req);

  // Only verified proxy admins can override or change the active proxy during login
  let effectiveProxyUrl = proxyContext.getStore();
  if (adminUnlocked) {
    const rawProxyField = typeof body.proxy === 'string' ? body.proxy.trim() : String(req.headers['x-proxy-config'] || '').trim();
    if (body.proxyEnabled === false) {
      setDeviceProxyRecord(deviceId, false);
      effectiveProxyUrl = undefined;
    } else if (rawProxyField) {
      const validated = normalizeAndValidateProxyUrl(rawProxyField);
      if (!validated) {
        return res.status(400).json({
          success: false,
          proxyError: true,
          msg: 'Invalid or blocked proxy address. Use a public IP:PORT or http://ip:port.'
        });
      }
      setDeviceProxyRecord(deviceId, true, validated.url);
      effectiveProxyUrl = validated.url;
    }
  }

  const proxyDisplay = getProxyDisplay(effectiveProxyUrl);
  const proxyMeta = adminUnlocked
    ? effectiveProxyUrl
      ? { proxyUsed: proxyDisplay, mode: 'proxy' as const }
      : { proxyUsed: 'Direct', mode: 'direct' as const }
    : {};

  if (!rawLoginId || !password) {
    return res.status(400).json({ success: false, msg: 'Vidyagram ID and password are required.', ...proxyMeta });
  }

  const digitsOnly = rawLoginId.replace(/\D+/g, '');
  const normalizedId = !rawLoginId.includes('@') && digitsOnly.length === 10 ? digitsOnly : rawLoginId.includes('@') ? rawLoginId.toLowerCase() : rawLoginId;

  try {
    const upstream = await proxyContext.run(effectiveProxyUrl, () =>
      fetchWith503Retry(
        `${VIDYAGRAM_API_BASE}/users/login`,
        {
          method: 'POST',
          headers: { ...UPSTREAM_HEADERS, 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: normalizedId, password, logged_in_via: 'web', customer_id: VIDYAGRAM_CUSTOMER_ID })
        },
        { timeoutMs: 12000, maxRetries: effectiveProxyUrl ? 1 : 3, label: 'vidyagram/login', logTextBody: false }
      )
    );

    if (upstream.status === 503) {
      const retryAfter = upstream.headers.get('retry-after');
      if (retryAfter) res.setHeader('Retry-After', retryAfter);
      return res.status(503).json({ success: false, msg: 'Vidyagram server returned 503. Please try again.', ...proxyMeta });
    }

    const rawText = await upstream.text().catch(() => '');
    interface LoginJson {
      state?: number;
      msg?: string;
      message?: string;
      error?: string;
      data?: Record<string, unknown> | null;
    }
    const json = ((): LoginJson | null => {
      if (!rawText) return null;
      try {
        return JSON.parse(rawText) as LoginJson;
      } catch {
        return null;
      }
    })();

    if (!json) {
      const ct = upstream.headers.get('content-type') || '';
      if (isCloudflareBlockHtml(upstream.status, ct, rawText)) {
        const blockMsg = adminUnlocked
          ? effectiveProxyUrl
            ? `Connection blocked via ${proxyDisplay} (HTTP ${upstream.status}).`
            : getCloudflareBlockMessage(upstream, 'this login request')
          : 'Unable to reach Vidyagram right now. Please try again shortly.';
        return res.status(502).json({
          success: false,
          ...(adminUnlocked ? { cloudflareBlocked: true } : {}),
          msg: blockMsg,
          ...proxyMeta
        });
      }
      return res.status(502).json({ success: false, msg: `Unexpected response (${upstream.status}).`, ...proxyMeta });
    }
    const innerData = json.data && typeof json.data === 'object' ? json.data : null;

    if (innerData?.requiresOtp && innerData?.preAuthToken) {
      return res.status(200).json({ success: false, requiresOtp: true, preAuthToken: String(innerData.preAuthToken), msg: json.msg || 'Enter OTP.', ...proxyMeta });
    }

    const stateNum = Number(json.state ?? upstream.status);
    if (!upstream.ok || stateNum !== 200 || !innerData) {
      const upstreamMsg = String(json.msg || json.message || json.error || '').trim();
      const isBlockedOrServer =
        upstream.status === 403 ||
        stateNum === 403 ||
        upstream.status === 429 ||
        upstream.status >= 500;
      if (isBlockedOrServer) {
        return res.status(upstream.status === 429 ? 429 : 502).json({
          success: false,
          ...(adminUnlocked && (upstream.status === 403 || stateNum === 403) ? { cloudflareBlocked: true } : {}),
          msg:
            upstreamMsg ||
            (adminUnlocked
              ? `Vidyagram rejected this request (HTTP ${upstream.status}).`
              : 'Unable to sign in right now. Please try again shortly.'),
          ...proxyMeta
        });
      }
      return res.status(upstream.status === 401 || stateNum === 401 ? 401 : 400).json({
        success: false,
        msg: upstreamMsg || 'Invalid Vidyagram ID or password.',
        ...proxyMeta
      });
    }

    const session = createUserSession({ userData: innerData, loginId: normalizedId, password, deviceId });
    if (!session) return res.status(502).json({ success: false, msg: 'No auth token returned.', ...proxyMeta });

    enrollUserInGlobalCatalog(session.userId);
    setSessionCookies(res, session, req);
    return res.json({ success: true, session: serializePublicSession(session), enrolledIds: session.enrolledIds, batches: getGlobalBatches(), ...proxyMeta });
  } catch (err: unknown) {
    return res.status(502).json({
      success: false,
      ...(adminUnlocked && effectiveProxyUrl ? { proxyError: true } : {}),
      msg: adminUnlocked && effectiveProxyUrl
        ? formatProxyErrorMessage(err, proxyDisplay)
        : 'Unable to connect to Vidyagram right now. Please try again shortly.',
      ...proxyMeta
    });
  }
});

app.post('/api/auth/verify_otp', async (req: Request, res: Response) => {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const otp = String(body.otp || '').trim();
  const preAuthToken = String(body.preAuthToken || '').trim();
  const loginId = String(body.loginId || '').trim();

  if (!otp || !preAuthToken) return res.status(400).json({ success: false, msg: 'OTP and pre-auth token are required.' });

  try {
    const upstream = await fetchWith503Retry(
      `${VIDYAGRAM_API_BASE}/users/verify-login-otp`,
      { method: 'POST', headers: { ...UPSTREAM_HEADERS, 'Content-Type': 'application/json' }, body: JSON.stringify({ otp, preAuthToken }) },
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/verify_otp', logTextBody: false }
    );
    if (upstream.status === 503) return res.status(503).json({ success: false, msg: 'Vidyagram server returned 503.' });

    const rawText = await upstream.text().catch(() => '');
    interface OtpJson {
      state?: number;
      msg?: string;
      data?: Record<string, unknown> | null;
    }
    const json = ((): OtpJson | null => {
      if (!rawText) return null;
      try {
        return JSON.parse(rawText) as OtpJson;
      } catch {
        return null;
      }
    })();
    if (!json && isCloudflareBlockHtml(upstream.status, upstream.headers.get('content-type') || '', rawText)) {
      const adminUnlocked = isProxyAdminUnlocked(req);
      return res.status(502).json({
        success: false,
        ...(adminUnlocked ? { cloudflareBlocked: true } : {}),
        msg: adminUnlocked
          ? getCloudflareBlockMessage(upstream, 'OTP verification')
          : 'Unable to verify OTP right now. Please try again later.'
      });
    }
    if (!upstream.ok || !json?.data) return res.status(401).json({ success: false, msg: json?.msg || 'Wrong OTP.' });

    const deviceId = getOrCreateDeviceId(req);
    const session = createUserSession({ userData: json.data, loginId: loginId || 'Vidyagram User', deviceId });
    if (!session) return res.status(502).json({ success: false, msg: 'No auth token returned.' });

    enrollUserInGlobalCatalog(session.userId);
    setSessionCookies(res, session, req);
    return res.json({ success: true, session: serializePublicSession(session), enrolledIds: session.enrolledIds, batches: getGlobalBatches() });
  } catch (err: unknown) {
    return res.status(502).json({ success: false, msg: (err as Error).message || 'OTP verification failed.' });
  }
});

app.get('/api/auth/session', async (req: Request, res: Response) => {
  const { session, reason } = resolveSessionDetailsFromReq(req);
  if (!session) {
    if (reason === 'invalid') clearSessionCookie(res, req);
    return res.status(401).json({ success: false, authenticated: false, sessionExpired: reason === 'invalid', reason });
  }

  // Always roll the permanent HttpOnly cookies forward after refreshing/re-logging in
  const refreshState = await tryRefreshSessionToken(session, !session.token);
  let reauthWarning: string | undefined;
  if (refreshState === 'auth_rejected') {
    reauthWarning = 'Your Vidyagram password may have changed. Cached batches stay available until you re-login.';
  }

  try {
    let checkRes = await fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/courses/my-courses`,
      (headers) => ({ method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ userId: session.userId }) }),
      { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/session_check', logTextBody: false }
    );
    let checkJson = await checkRes.json().catch(() => null);
    if (isUpstreamUnauthorized(checkRes.status, checkJson as { state?: unknown; msg?: string; message?: string } | null)) {
      const relogState = await reloginSessionWithStoredCreds(session);
      if (relogState === 'ok') {
        checkRes = await fetchWith503Retry(
          `${VIDYAGRAM_API_BASE}/courses/my-courses`,
          { method: 'POST', headers: { ...buildAuthHeaders(session), 'Content-Type': 'application/json' }, body: JSON.stringify({ userId: session.userId }) },
          { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/session_check_retry', logTextBody: false }
        );
        checkJson = await checkRes.json().catch(() => null);
      } else if (relogState === 'auth_rejected') {
        reauthWarning = 'Your Vidyagram password may have changed. Cached batches stay available until you re-login.';
      }
    }
    if (checkRes.ok && checkJson) {
      const batches = extractMyCourses(checkJson);
      syncUserBatchEnrollments(session.userId, batches);
      myCoursesCache.set(session.sessionId, { batches: getPermanentBatchesForUser(session.userId, batches), fetchedAt: Date.now() });
    }
  } catch {}

  enrollUserInGlobalCatalog(session.userId);
  touchSessionActivity(session);
  saveUserStore();
  setSessionCookies(res, session, req);

  const cachedGlobal = myCoursesCache.get(session.sessionId)?.batches || [];
  return res.json({
    success: true,
    authenticated: true,
    session: serializePublicSession(session),
    enrolledIds: userStore.enrolledByUser[session.userId] || session.enrolledIds || [],
    batches: getGlobalBatches(cachedGlobal),
    ...(reauthWarning ? { reauthWarning } : {})
  });
});

app.post('/api/auth/logout', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ success: false, msg: 'Cross-origin request blocked.' });
  const session = resolveSessionFromReq(req);
  if (session) {
    if (session.token) {
      fetchWithTimeout(`${VIDYAGRAM_API_BASE}/users/logout`, { method: 'POST', headers: buildAuthHeaders(session) }, 5000).catch(() => {});
    }
    invalidateSession(session);
  }
  clearSessionCookie(res, req);
  appendHttpOnlyCookie(res, PROXY_ADMIN_COOKIE_NAME, '', 0, req);
  return res.json({ success: true });
});

app.all('/api/user/sync', (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ success: false, msg: 'Cross-origin request blocked.' });
  const session = resolveSessionFromReq(req);
  if (!session) return res.status(401).json({ success: false, msg: 'Login required.' });

  const isAllowedBookmark = (id: string) => isBatchInGlobalCatalog(id) || isUserEnrolledInBatchLocal(session.userId, id);
  if (req.method === 'POST') {
    const incoming = Array.isArray(req.body?.enrolledIds) ? (req.body.enrolledIds as Array<string | number>).map((x) => String(x).trim()).filter(Boolean) : [];
    const next = Array.from(new Set(incoming)).filter(isAllowedBookmark);
    session.enrolledIds = next;
    userStore.enrolledByUser[session.userId] = next;
    saveUserStore();
  }
  const savedIds = (userStore.enrolledByUser[session.userId] || session.enrolledIds || []).filter(isAllowedBookmark);
  return res.json({ success: true, enrolledIds: savedIds });
});

app.get('/api/batches', async (req: Request, res: Response) => {
  const { session, reason } = resolveSessionDetailsFromReq(req);
  if (!session) {
    if (reason === 'invalid') clearSessionCookie(res, req);
    return res.status(401).json({ sessionExpired: true, error: 'Please sign in first.' });
  }

  const initialToken = session.token;
  setSessionCookies(res, session, req);
  const permanentFallback = getPermanentBatchesForUser(session.userId);
  const refreshState = await tryRefreshSessionToken(session, false);
  if (refreshState === 'auth_rejected' && permanentFallback.length > 0) {
    return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
  }

  const forceRefresh = req.query.force === '1';
  const cached = myCoursesCache.get(session.sessionId);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAt < 15_000) {
    const mergedCached = getPermanentBatchesForUser(session.userId, cached.batches);
    return res.json({ new: mergedCached, total: mergedCached.length });
  }

  try {
    let upstream = await fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/courses/my-courses`,
      (headers) => ({ method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ userId: session.userId }) }),
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/my-courses', logTextBody: false }
    );

    if (upstream.status === 503) {
      if (permanentFallback.length > 0) return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
      return res.status(503).json({ error: 'Vidyagram server returned 503.' });
    }

    const rawText = await upstream.text().catch(() => '');
    let json: unknown = parseJsonText<unknown>(rawText);
    if (isUpstreamUnauthorized(upstream.status, json as { state?: unknown; msg?: string; message?: string } | null)) {
      const relogState = await reloginSessionWithStoredCreds(session);
      if (relogState !== 'ok') {
        if (permanentFallback.length > 0) return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
        return res.status(503).json({ error: 'Vidyagram session is refreshing. Please retry in a moment.' });
      }
      upstream = await fetchWith503Retry(
        `${VIDYAGRAM_API_BASE}/courses/my-courses`,
        { method: 'POST', headers: { ...buildAuthHeaders(session), 'Content-Type': 'application/json' }, body: JSON.stringify({ userId: session.userId }) },
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/my-courses_retry', logTextBody: false }
      );
      json = await upstream.json().catch(() => null);
    }

    if (session.token && session.token !== initialToken) {
      setSessionCookies(res, session, req);
    }

    if (!upstream.ok || !json) {
      if (permanentFallback.length > 0) return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
      const ct = upstream.headers.get('content-type') || '';
      if (!json && isCloudflareBlockHtml(upstream.status, ct, rawText)) {
        return res.status(502).json({ error: getCloudflareBlockMessage(upstream, 'loading your batches') });
      }
      return res.status(502).json({ error: `Vidyagram returned status ${upstream.status}` });
    }

    const liveBatches = extractMyCourses(json);
    syncUserBatchEnrollments(session.userId, liveBatches);
    const mergedBatches = getPermanentBatchesForUser(session.userId, liveBatches);
    myCoursesCache.set(session.sessionId, { batches: mergedBatches, fetchedAt: Date.now() });
    return res.json({ new: mergedBatches, total: mergedBatches.length });
  } catch (err: unknown) {
    if (permanentFallback.length > 0) return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
    return res.status(502).json({ error: (err as Error).message || 'Failed to load batches.' });
  }
});

interface VidyagramClassObj {
  _id?: string;
  id?: string;
  classId?: string;
  courseClassId?: string;
  course?: string;
  courseId?: string;
  title?: string;
  className?: string;
  teacherName?: string;
  facultyName?: string;
  duration?: number;
  image?: string;
  thumbnail?: string;
  class_link?: string;
  link?: string;
  videoUrl?: string;
  streamUrl?: string;
  isYoutubeRedirect?: boolean;
  is_aws_video?: boolean;
  streamStatus?: string;
  hasPlayback?: boolean;
  startDate?: string;
  addedAt?: string;
  classCreatedAt?: string;
  classPdf?: Array<{ id?: string; _id?: string; pdfId?: string; title?: string; fileName?: string; name?: string; asset?: { sizeBytes?: number } }>;
}

function normalizeVidyagramClass(cls: VidyagramClassObj, fallbackCourseId: string, parentId: string) {
  const videoId = String(cls.classId || cls._id || cls.id || cls.courseClassId || '').trim();
  if (!videoId) return null;
  const activeBatchId = String(fallbackCourseId || cls.course || cls.courseId || '').trim();
  const clsCourseId = String(cls.course || cls.courseId || fallbackCourseId).trim();
  const rawLink = String(cls.class_link || cls.link || cls.videoUrl || cls.streamUrl || '').trim();
  const isBareYtId = /^[a-zA-Z0-9_-]{11}$/.test(rawLink) && !cls.hasPlayback && !cls.is_aws_video;
  const isYt = Boolean(cls.isYoutubeRedirect) || /youtube\.com|youtu\.be/i.test(rawLink) || isBareYtId;
  const isDirectHttp = /^https?:\/\//i.test(rawLink) && !isYt;
  const clsTitle = String(cls.title || cls.className || 'Untitled Lecture').trim();
  const rawType = String((cls as unknown as Record<string, unknown>).material_type || (cls as unknown as Record<string, unknown>).type || '').toUpperCase();
  const mediaType: 'VIDEO' | 'AUDIO' = rawType === 'AUDIO' || /\.(mp3|m4a|aac|ogg|wav|opus|flac)(\?|#|$)/i.test(rawLink) ? 'AUDIO' : 'VIDEO';

  const attachedPdfs = (Array.isArray(cls.classPdf) ? cls.classPdf : [])
    .map((p) => {
      const pdfId = String(p.id || p.pdfId || p._id || '').trim();
      if (!pdfId) return null;
      return {
        id: pdfId,
        title: String(p.title || p.fileName || p.name || 'Class Notes').trim(),
        pdf_link: `${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/pdfs/${encodeURIComponent(pdfId)}/access`,
        sizeBytes: p.asset?.sizeBytes || 0
      };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  const firstPdfUrl = attachedPdfs[0]?.pdf_link || '';
  const thumb = wrapImgProxy(cls.image || cls.thumbnail);
  const streamStatus = String(cls.streamStatus || '').toLowerCase();
  const isUpcoming = streamStatus === 'upcoming' || (cls.hasPlayback === false && !isYt && !isDirectHttp && !rawLink);
  const liveStatus = !isUpcoming && streamStatus === 'live' ? 1 : isUpcoming ? 2 : 0;

  const baseRecord: BatchVideoRecord = {
    id: videoId,
    batchId: activeBatchId,
    sourceCourseId: clsCourseId,
    parentId,
    title: clsTitle,
    materialType: mediaType,
    thumbnail: thumb,
    durationSecs: String(cls.duration || 0),
    eventDate: cls.startDate || cls.addedAt || cls.classCreatedAt || '',
    teacherName: cls.teacherName || cls.facultyName || '',
    ytUrl: isYt ? rawLink : '',
    directUrl: isDirectHttp ? rawLink : '',
    pdfUrl: firstPdfUrl,
    classPdfs: attachedPdfs,
    liveStatus,
    updatedAt: new Date().toISOString()
  };

  if (activeBatchId) {
    classMetaCache.set(`${activeBatchId}_${videoId}`, { title: clsTitle, ytUrl: isYt ? rawLink : '', directUrl: isDirectHttp ? rawLink : '', pdfUrl: firstPdfUrl });
    upsertBatchVideo(activeBatchId, baseRecord);
  }
  if (clsCourseId && clsCourseId !== activeBatchId) {
    classMetaCache.set(`${clsCourseId}_${videoId}`, { title: clsTitle, ytUrl: isYt ? rawLink : '', directUrl: isDirectHttp ? rawLink : '', pdfUrl: firstPdfUrl });
    upsertBatchVideo(clsCourseId, { ...baseRecord, batchId: clsCourseId });
  }

  return {
    id: videoId,
    course_id: activeBatchId || clsCourseId,
    source_course_id: clsCourseId,
    parent_id: parentId,
    Title: clsTitle,
    title: clsTitle,
    material_type: mediaType,
    type: mediaType,
    thumbnail: thumb,
    duration: '',
    duration_in_secs: String(cls.duration || 0),
    event_date: cls.startDate || cls.addedAt || cls.classCreatedAt || '',
    teacherName: cls.teacherName || cls.facultyName || '',
    pdf_link: firstPdfUrl,
    class_pdfs: attachedPdfs,
    live_status: liveStatus
  };
}

interface VidyagramTopicObj {
  topicId?: string;
  _id?: string;
  id?: string;
  topicName?: string;
  title?: string;
  totalClasses?: number;
  pdfCount?: number;
  topicImage?: string;
  image?: string;
  sections?: Array<{ _id?: string; id?: string; sectionName?: string; sectionImage?: string; image?: string; classCount?: number }>;
}

async function fetchTopicAndSectionContents(
  courseId: string,
  parentId: string,
  session: SessionRecord
): Promise<{ items: unknown[]; errorStatus?: number; errorMsg?: string }> {
  const items: unknown[] = [];

  if (parentId.startsWith('topic:')) {
    const topicId = parentId.slice('topic:'.length).trim();
    const [classesRes, pdfsRes] = await Promise.all([
      fetchVidyagramWith401Retry(
        session,
        `${VIDYAGRAM_API_BASE}/topics/${encodeURIComponent(topicId)}/classes?courseId=${encodeURIComponent(courseId)}&userId=${encodeURIComponent(session.userId)}`,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/topic_classes', logTextBody: false }
      ),
      fetchWithTimeout(`${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs?groupBy=topic`, { headers: buildAuthHeaders(session) }, 10000).catch(() => null)
    ]);

    if (classesRes.status === 503) return { items: [], errorStatus: 503, errorMsg: 'Vidyagram server returned 503.' };

    let activeClassesRes = classesRes;
    let classesJson = (await activeClassesRes.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      message?: string;
      data?: VidyagramClassObj[] | { classes?: VidyagramClassObj[]; pdfs?: Array<Record<string, unknown>> };
      classes?: VidyagramClassObj[];
    } | null;

    if (isUpstreamUnauthorized(activeClassesRes.status, classesJson)) {
      const relogState = await reloginSessionWithStoredCreds(session);
      if (relogState !== 'ok') {
        return { items: [], errorStatus: 503, errorMsg: 'Vidyagram session is refreshing. Please retry in a moment.' };
      }
      activeClassesRes = await fetchWith503Retry(
        `${VIDYAGRAM_API_BASE}/topics/${encodeURIComponent(topicId)}/classes?courseId=${encodeURIComponent(courseId)}&userId=${encodeURIComponent(session.userId)}`,
        { headers: buildAuthHeaders(session) },
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/topic_classes_retry', logTextBody: false }
      );
      classesJson = (await activeClassesRes.json().catch(() => null)) as typeof classesJson;
    }

    const rawClasses: VidyagramClassObj[] = Array.isArray(classesJson?.data)
      ? classesJson.data
      : Array.isArray((classesJson?.data as { classes?: VidyagramClassObj[] } | undefined)?.classes)
      ? ((classesJson?.data as { classes?: VidyagramClassObj[] }).classes || [])
      : Array.isArray(classesJson?.classes)
      ? classesJson.classes
      : [];

    for (const cls of rawClasses) {
      const normalized = normalizeVidyagramClass(cls, courseId, parentId);
      if (normalized) items.push(normalized);
    }

    if (pdfsRes && pdfsRes.ok) {
      const pdfsJson = (await pdfsRes.json().catch(() => null)) as { data?: { topics?: Array<{ topicId?: string; _id?: string; pdfs?: Array<Record<string, unknown>> }> } } | null;
      const matchedTopic = (pdfsJson?.data?.topics || []).find((t) => String(t.topicId || t._id || '') === topicId);
      for (const pdf of matchedTopic?.pdfs || []) {
        const pdfId = String(pdf.id || pdf.pdfId || pdf._id || '').trim();
        if (!pdfId) continue;
        const pdfTitle = String(pdf.title || pdf.fileName || pdf.name || 'PDF Document').trim();
        items.push({
          id: pdfId,
          course_id: String(pdf.course || courseId),
          parent_id: parentId,
          Title: pdfTitle,
          title: pdfTitle,
          material_type: 'PDF',
          type: 'PDF',
          pdf_link: `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs/${encodeURIComponent(pdfId)}/access`,
          event_date: String(pdf.createdAt || pdf.updatedAt || ''),
          teacherName: String(pdf.teacherName || '')
        });
      }
    }
    return { items };
  }

  const [tsRes, pdfsRes] = await Promise.all([
    fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/topic-and-section?courseId=${encodeURIComponent(courseId)}&userId=${encodeURIComponent(session.userId)}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/topic_section', logTextBody: false }
    ),
    parentId === '-1'
      ? fetchWithTimeout(`${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs?groupBy=topic`, { headers: buildAuthHeaders(session) }, 10000).catch(() => null)
      : Promise.resolve(null)
  ]);

  if (tsRes.status === 503) return { items: [], errorStatus: 503, errorMsg: 'Vidyagram server returned 503.' };

  let activeTsRes = tsRes;
  let tsJson = (await activeTsRes.json().catch(() => null)) as {
    state?: number;
    msg?: string;
    message?: string;
    data?: { topics?: VidyagramTopicObj[] };
    topics?: VidyagramTopicObj[];
  } | null;

  if (isUpstreamUnauthorized(activeTsRes.status, tsJson)) {
    const relogState = await reloginSessionWithStoredCreds(session);
    if (relogState !== 'ok') {
      return { items: [], errorStatus: 503, errorMsg: 'Vidyagram session is refreshing. Please retry in a moment.' };
    }
    activeTsRes = await fetchWith503Retry(
      `${VIDYAGRAM_API_BASE}/topic-and-section?courseId=${encodeURIComponent(courseId)}&userId=${encodeURIComponent(session.userId)}`,
      { headers: buildAuthHeaders(session) },
      { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/topic_section_retry', logTextBody: false }
    );
    tsJson = (await activeTsRes.json().catch(() => null)) as typeof tsJson;
  }

  const topics: VidyagramTopicObj[] = tsJson?.data?.topics || tsJson?.topics || [];

  if (parentId.startsWith('section:')) {
    const targetSecId = parentId.slice('section:'.length).trim();
    for (const topic of topics) {
      if (!(topic.sections || []).some((s) => String(s._id || s.id || '') === targetSecId)) continue;
      const tId = String(topic.topicId || topic._id || topic.id || '').trim();
      if (!tId) continue;
      items.push({
        id: `topic:${tId}`,
        course_id: courseId,
        parent_id: parentId,
        Title: String(topic.topicName || topic.title || 'Subject'),
        title: String(topic.topicName || topic.title || 'Subject'),
        material_type: 'FOLDER',
        type: 'FOLDER',
        thumbnail: wrapImgProxy(topic.topicImage || topic.image),
        videos_count: topic.totalClasses ?? 0,
        files_count: topic.pdfCount ?? 0
      });
    }
    return { items };
  }

  const sectionMap = new Map<string, { id: string; name: string; image: string; videos: number; pdfs: number }>();
  const directTopics: VidyagramTopicObj[] = [];

  for (const topic of topics) {
    const secs = Array.isArray(topic.sections) ? topic.sections.filter((s) => s && (s._id || s.id) && s.sectionName) : [];
    if (secs.length > 0) {
      for (const sec of secs) {
        const sId = String(sec._id || sec.id || '').trim();
        if (!sId) continue;
        const existing = sectionMap.get(sId);
        if (!existing) {
          sectionMap.set(sId, {
            id: sId,
            name: String(sec.sectionName || 'Section'),
            image: String(sec.sectionImage || sec.image || ''),
            videos: Number(sec.classCount ?? topic.totalClasses ?? 0),
            pdfs: Number(topic.pdfCount ?? 0)
          });
        } else {
          existing.videos += Number(topic.totalClasses ?? 0);
          existing.pdfs += Number(topic.pdfCount ?? 0);
        }
      }
    } else {
      directTopics.push(topic);
    }
  }

  for (const sec of sectionMap.values()) {
    items.push({ id: `section:${sec.id}`, course_id: courseId, parent_id: parentId, Title: sec.name, title: sec.name, material_type: 'FOLDER', type: 'FOLDER', thumbnail: wrapImgProxy(sec.image), videos_count: sec.videos, files_count: sec.pdfs });
  }
  for (const topic of directTopics) {
    const tId = String(topic.topicId || topic._id || topic.id || '').trim();
    if (!tId) continue;
    items.push({ id: `topic:${tId}`, course_id: courseId, parent_id: parentId, Title: String(topic.topicName || topic.title || 'Subject'), title: String(topic.topicName || topic.title || 'Subject'), material_type: 'FOLDER', type: 'FOLDER', thumbnail: wrapImgProxy(topic.topicImage || topic.image), videos_count: topic.totalClasses ?? 0, files_count: topic.pdfCount ?? 0 });
  }

  if (pdfsRes && pdfsRes.ok && items.length === 0) {
    const pdfsJson = (await pdfsRes.json().catch(() => null)) as { data?: { topics?: Array<{ pdfs?: Array<Record<string, unknown>> }> } } | null;
    for (const topicGrp of pdfsJson?.data?.topics || []) {
      for (const pdf of topicGrp.pdfs || []) {
        const pdfId = String(pdf.id || pdf.pdfId || pdf._id || '').trim();
        if (!pdfId) continue;
        const pdfTitle = String(pdf.title || pdf.fileName || pdf.name || 'PDF Document').trim();
        items.push({ id: pdfId, course_id: String(pdf.course || courseId), parent_id: parentId, Title: pdfTitle, title: pdfTitle, material_type: 'PDF', type: 'PDF', pdf_link: `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs/${encodeURIComponent(pdfId)}/access`, event_date: String(pdf.createdAt || pdf.updatedAt || ''), teacherName: String(pdf.teacherName || '') });
      }
    }
  }
  return { items };
}

app.get('/api/batch/:batchId/videos', async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    return res.status(401).json({ sessionExpired: true, error: 'Please sign in first.' });
  }
  const batchId = String(req.params.batchId || '').trim();
  const access = await verifyBatchAccess(session, batchId);
  if (!access.allowed) return res.status(access.status).json({ error: access.error });
  const videos = listBatchMediaItems(batchId);
  return res.json({ batchId, enrolled: true, total: videos.length, videos });
});

app.get(['/api/folder_contents', '/get/folder_contentsv3'], async (req: Request, res: Response) => {
  const { session, reason } = resolveSessionDetailsFromReq(req);
  if (!session) {
    if (reason === 'invalid') clearSessionCookie(res, req);
    return res.status(401).json({ status: 401, sessionExpired: true, error: 'Please sign in first.' });
  }
  await tryRefreshSessionToken(session, false);

  const courseId = String(req.query.course_id || req.query.batch_id || req.query.id || '').trim();
  const parentId = String(req.query.parent_id || '-1').trim();
  const rawPathParam = req.query.path ? String(req.query.path) : '';
  if (!courseId) return res.status(400).json({ status: 400, error: 'course_id is required' });

  const access = await verifyBatchAccess(session, courseId);
  if (!access.allowed) return res.status(access.status).json({ status: access.status, error: access.error });

  try {
    if (parentId.startsWith('section:') || parentId.startsWith('topic:')) {
      const topicResult = await fetchTopicAndSectionContents(courseId, parentId, session);
      if (topicResult.errorStatus) return res.status(topicResult.errorStatus).json({ status: topicResult.errorStatus, error: topicResult.errorMsg });
      return res.json({ status: 200, message: 'Success', data: topicResult.items, path: [] });
    }

    let pathArray: string[] = [];
    if (rawPathParam) {
      try {
        const p = JSON.parse(rawPathParam);
        pathArray = Array.isArray(p) ? p.map(String) : [rawPathParam];
      } catch {
        pathArray = [rawPathParam];
      }
    } else if (parentId && parentId !== '-1') {
      try {
        const p = JSON.parse(parentId);
        pathArray = Array.isArray(p) ? p.map(String) : [parentId];
      } catch {
        pathArray = [parentId];
      }
    }

    const query = new URLSearchParams({ userId: session.userId });
    if (pathArray.length > 0) query.set('path', JSON.stringify(pathArray));

    let upstream = await fetchVidyagramWith401Retry(session, `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/folder?${query.toString()}`, (headers) => ({ headers }), { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/folder', logTextBody: false });

    if (upstream.status === 403 || upstream.status === 404) {
      for (const peerSession of findActiveBatchMemberSessions(courseId, session.sessionId)) {
        try {
          const peerRes = await fetchVidyagramWith401Retry(peerSession, `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/folder?${query.toString()}`, (headers) => ({ headers }), { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/folder_catalog_peer', logTextBody: false });
          if (peerRes.ok) {
            upstream = peerRes;
            break;
          }
        } catch {}
      }
    }

    if (upstream.status === 503) return res.status(503).json({ status: 503, error: 'Vidyagram server returned 503.' });

    type FolderJson = {
      state?: number;
      msg?: string;
      message?: string;
      data?: {
        path?: string[];
        folders?: Array<{ name?: string; videos?: number; pdfs?: number; position?: number; image?: string }>;
        classes?: VidyagramClassObj[];
        pdfs?: Array<{ id?: string; _id?: string; pdfId?: string; course?: string; title?: string; fileName?: string; name?: string; teacherName?: string; createdAt?: string; updatedAt?: string; asset?: { sizeBytes?: number } }>;
      };
    };
    const rawText = await upstream.text().catch(() => '');
    let json = parseJsonText<FolderJson>(rawText);

    if (!json && isCloudflareBlockHtml(upstream.status, upstream.headers.get('content-type') || '', rawText)) {
      const mappedVideos = parentId === '-1' ? listBatchMediaItems(courseId) : [];
      if (mappedVideos.length > 0) return res.json({ status: 200, message: 'Success', data: mappedVideos, path: [] });
      return res.status(502).json({ status: 502, error: getCloudflareBlockMessage(upstream, 'loading course contents') });
    }

    if (isUpstreamUnauthorized(upstream.status, json)) {
      const relogState = await reloginSessionWithStoredCreds(session);
      if (relogState !== 'ok') {
        const mappedVideos = parentId === '-1' ? listBatchMediaItems(courseId) : [];
        if (mappedVideos.length > 0) return res.json({ status: 200, message: 'Success', data: mappedVideos, path: [] });
        return res.status(503).json({ status: 503, error: 'Vidyagram session is refreshing. Please retry in a moment.' });
      }
      upstream = await fetchWith503Retry(
        `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/folder?${query.toString()}`,
        { headers: buildAuthHeaders(session) },
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/folder_retry', logTextBody: false }
      );
      json = (await upstream.json().catch(() => null)) as typeof json;
    }

    const stateNum = Number(json?.state ?? upstream.status);
    if (!json || !upstream.ok || (json.state && stateNum !== 200)) {
      if (parentId === '-1' && (stateNum === 404 || stateNum === 400 || stateNum === 403)) {
        const topicResult = await fetchTopicAndSectionContents(courseId, '-1', session);
        if (!topicResult.errorStatus && topicResult.items.length > 0) return res.json({ status: 200, message: 'Success', data: topicResult.items, path: [] });
        const mappedVideos = listBatchMediaItems(courseId);
        if (mappedVideos.length > 0) return res.json({ status: 200, message: 'Success', data: mappedVideos, path: [] });
      }
      if (stateNum === 404 || stateNum === 403) return res.json({ status: 200, message: 'Success', data: [], path: pathArray });
      return res.status(502).json({ status: stateNum, error: json?.msg || `Status ${stateNum}` });
    }

    const folderData = json.data || {};
    const currentPath = Array.isArray(folderData.path) ? folderData.path : pathArray;
    const items: unknown[] = [];

    for (const folder of [...(folderData.folders || [])].sort((a, b) => (a.position ?? 9999) - (b.position ?? 9999))) {
      if (!folder.name) continue;
      items.push({ id: JSON.stringify([...currentPath, folder.name]), course_id: courseId, parent_id: parentId, Title: folder.name, title: folder.name, material_type: 'FOLDER', type: 'FOLDER', thumbnail: wrapImgProxy(folder.image), videos_count: folder.videos ?? 0, files_count: folder.pdfs ?? 0 });
    }
    for (const cls of folderData.classes || []) {
      const normalized = normalizeVidyagramClass(cls, courseId, parentId);
      if (normalized) items.push(normalized);
    }
    for (const pdf of folderData.pdfs || []) {
      const pdfId = String(pdf.id || pdf.pdfId || pdf._id || '').trim();
      if (!pdfId) continue;
      const pdfCourseId = String(pdf.course || courseId).trim();
      const pdfTitle = String(pdf.title || pdf.fileName || pdf.name || 'PDF Document').trim();
      items.push({ id: pdfId, course_id: pdfCourseId, parent_id: parentId, Title: pdfTitle, title: pdfTitle, material_type: 'PDF', type: 'PDF', pdf_link: `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(pdfCourseId)}/pdfs/${encodeURIComponent(pdfId)}/access`, event_date: pdf.createdAt || pdf.updatedAt || '', teacherName: pdf.teacherName || '', sizeBytes: pdf.asset?.sizeBytes || 0 });
    }

    if (parentId === '-1' && items.length === 0) {
      const topicResult = await fetchTopicAndSectionContents(courseId, '-1', session);
      if (!topicResult.errorStatus && topicResult.items.length > 0) return res.json({ status: 200, message: 'Success', data: topicResult.items, path: [] });
      const mappedVideos = listBatchMediaItems(courseId);
      if (mappedVideos.length > 0) return res.json({ status: 200, message: 'Success', data: mappedVideos, path: [] });
    }

    return res.json({ status: 200, message: 'Success', data: items, path: currentPath });
  } catch (err: unknown) {
    return res.status(502).json({ status: 502, error: (err as Error).message || 'Failed to load folder contents.' });
  }
});

app.get('/api/course_extras', async (req: Request, res: Response) => {
  const { session } = resolveSessionDetailsFromReq(req);
  if (!session) return res.status(401).json({ live: [], recent: [], tests: [], sessionExpired: true, error: 'Login required.' });
  await tryRefreshSessionToken(session, false);

  const courseId = String(req.query.course_id || req.query.batch_id || req.query.id || '').trim();
  if (!courseId) return res.status(400).json({ live: [], recent: [], tests: [], error: 'course_id is required' });

  const access = await verifyBatchAccess(session, courseId);
  if (!access.allowed) return res.status(access.status).json({ live: [], recent: [], tests: [], error: access.error });

  const fetchExtrasGroup = () => Promise.all([
    fetchWithTimeout(`${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/class-tabs`, { method: 'POST', headers: { ...buildAuthHeaders(session), 'Content-Type': 'application/json' }, body: JSON.stringify({ tab: 'today', limit: 50 }) }, 10000).catch(() => null),
    fetchWithTimeout(`${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/class-tabs`, { method: 'POST', headers: { ...buildAuthHeaders(session), 'Content-Type': 'application/json' }, body: JSON.stringify({ tab: 'previous', limit: 50 }) }, 10000).catch(() => null),
    fetchWithTimeout(`${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/tests?userId=${encodeURIComponent(session.userId)}`, { headers: buildAuthHeaders(session) }, 10000).catch(() => null)
  ]);

  try {
    let [todayRes, prevRes, testsRes] = await fetchExtrasGroup();

    if (todayRes?.status === 401 || prevRes?.status === 401 || testsRes?.status === 401) {
      const refreshed = await tryRefreshSessionToken(session, true);
      if (refreshed === 'ok') {
        [todayRes, prevRes, testsRes] = await fetchExtrasGroup();
      } else {
        return res.status(503).json({ live: [], recent: [], tests: [], error: 'Vidyagram session is refreshing. Please retry in a moment.' });
      }
    }

    const live: unknown[] = [];
    const recent: unknown[] = [];
    const seenVideoIds = new Set<string>();
    const collectClasses = (classes: VidyagramClassObj[], preferLive: boolean) => {
      for (const cls of classes) {
        const normalized = normalizeVidyagramClass(cls, courseId, '-1');
        if (!normalized || seenVideoIds.has(normalized.id)) continue;
        seenVideoIds.add(normalized.id);
        if (preferLive || normalized.live_status === 1 || normalized.live_status === 2) live.push(normalized);
        else recent.push(normalized);
      }
    };

    if (todayRes?.ok) {
      const tj = (await todayRes.json().catch(() => null)) as { data?: { classes?: VidyagramClassObj[] }; classes?: VidyagramClassObj[] } | null;
      collectClasses(tj?.data?.classes || tj?.classes || [], true);
    }
    if (prevRes?.ok) {
      const pj = (await prevRes.json().catch(() => null)) as { data?: { classes?: VidyagramClassObj[] }; classes?: VidyagramClassObj[] } | null;
      collectClasses(pj?.data?.classes || pj?.classes || [], false);
    }

    const tests: Array<{
      id: string;
      seriesId: string;
      title: string;
      questions: number;
      marks: number;
      negativeMarks: number;
      durationMins: number;
      isFree?: boolean;
      isAttempted?: boolean;
      attemptedCount?: number;
      maxAttemptLimit?: number;
      isPause?: boolean;
      bestScore?: number | null;
      score?: number | null;
      customTag?: string;
      testType?: string;
      liveFrom?: string;
      liveTo?: string;
      classTitle?: string;
      classId?: string;
      languages?: string[];
    }> = [];
    if (testsRes?.ok) {
      const testsJson = (await testsRes.json().catch(() => null)) as {
        data?:
          | Array<Record<string, unknown>>
          | {
              series?: Array<Record<string, unknown>>;
              tests?: Array<Record<string, unknown>>;
              freeTests?: Array<Record<string, unknown>>;
              all?: Array<Record<string, unknown>>;
            };
        series?: Array<Record<string, unknown>>;
        tests?: Array<Record<string, unknown>>;
      } | null;
      const d = testsJson?.data;
      const rawTests = Array.isArray(d)
        ? d
        : [
            ...(Array.isArray(d?.series) ? d.series : []),
            ...(Array.isArray(d?.tests) ? d.tests : []),
            ...(Array.isArray(d?.freeTests) ? d.freeTests : []),
            ...(Array.isArray(d?.all) ? d.all : []),
            ...(Array.isArray(testsJson?.series) ? testsJson.series : []),
            ...(Array.isArray(testsJson?.tests) ? testsJson.tests : [])
          ];
      const seenTestIds = new Set<string>();
      for (const t of rawTests) {
        if (!t || typeof t !== 'object') continue;
        const inner = (t.series && typeof t.series === 'object' ? t.series : t) as Record<string, unknown>;
        const tid = String(inner.seriesId || inner.series_id || inner._id || inner.id || t.seriesId || t.id || t._id || '').trim();
        if (!tid || seenTestIds.has(tid)) continue;
        seenTestIds.add(tid);
        tests.push({
          id: tid,
          seriesId: tid,
          title: String(inner.series_name || inner.title || inner.name || t.title || 'Practice Test').trim(),
          questions: Number(inner.totalQuestion ?? inner.totalquestion ?? inner.totalQuestions ?? inner.questions ?? inner.questionCount ?? 0) || 0,
          marks: Number(inner.marks ?? inner.totalMarks ?? inner.positive_marks ?? 0) || 0,
          negativeMarks: Number(inner.negativeMarks ?? inner.negative_marks ?? 0) || 0,
          durationMins: Number(inner.series_time ?? inner.duration ?? inner.durationMins ?? inner.time ?? 0) || 0,
          isFree: Boolean(inner.isFree ?? inner.is_free ?? t.isFree ?? true),
          isAttempted: Boolean(inner.is_attempted ?? inner.isAttempted ?? (inner.attempted_count && Number(inner.attempted_count) > 0)),
          attemptedCount: Number(inner.attempted_count ?? inner.attemptedCount ?? 0) || 0,
          maxAttemptLimit: Number(inner.max_attempted_limit ?? inner.maxAttemptLimit ?? 0) || 0,
          isPause: Boolean(inner.is_pause ?? inner.isPause ?? false),
          bestScore: typeof inner.bestScore === 'number' ? inner.bestScore : null,
          score: typeof inner.score === 'number' ? inner.score : null,
          customTag: inner.customTag ? String(inner.customTag) : undefined,
          testType: String(inner.main_tab || inner.test_type || 'test-series'),
          liveFrom: inner.live_from_date ? String(inner.live_from_date) : undefined,
          liveTo: inner.live_to_date ? String(inner.live_to_date) : undefined,
          classTitle: t.classTitle ? String(t.classTitle) : undefined,
          classId: t.classId ? String(t.classId) : undefined,
          languages: Array.isArray(inner.languages)
            ? inner.languages.map(String)
            : inner.is_bi_langual
            ? ['en', 'hi']
            : ['en']
        });
      }
    }

    return res.json({ live, recent: recent.slice(0, 30), tests });
  } catch {
    return res.json({ live: [], recent: [], tests: [] });
  }
});

// ==================== TEST SERIES PROXY ROUTES ====================

function resolveOptionalTestSession(req: Request): SessionRecord | null {
  try {
    return resolveSessionFromReq(req);
  } catch {
    return null;
  }
}

async function fetchTestUpstream(
  session: SessionRecord | null,
  url: string,
  buildInit: (headers: Record<string, string>) => RequestInit,
  options: { timeoutMs?: number; maxRetries?: number; label?: string } = {}
): Promise<globalThis.Response> {
  if (session?.token) {
    return fetchVidyagramWith401Retry(session, url, buildInit, { ...options, logTextBody: false });
  }
  return fetchWith503Retry(url, buildInit({ ...UPSTREAM_HEADERS }), { ...options, logTextBody: false });
}

function normalizeSeriesItem(raw: Record<string, unknown>, fallbackType = 'test-series') {
  const s = (raw.series && typeof raw.series === 'object' ? raw.series : raw) as Record<string, unknown>;
  const id = String(s._id || s.id || s.seriesId || s.series_id || '').trim();
  if (!id) return null;
  const negRaw = Number(s.negativeMarks ?? s.negative_marks ?? 0) || 0;
  const marks = Number(s.marks ?? s.totalMarks ?? 0) || 0;
  const questions = Number(s.totalQuestion ?? s.totalquestion ?? s.totalQuestions ?? s.questions ?? s.questionCount ?? 0) || 0;
  const durationMins = Number(s.series_time ?? s.duration ?? s.durationMins ?? s.minutes ?? 0) || 0;
  const mainCat = s.mainCategory && typeof s.mainCategory === 'object'
    ? String((s.mainCategory as Record<string, unknown>).mainCategoryName || (s.mainCategory as Record<string, unknown>).name || '')
    : '';
  const catName = s.category && typeof s.category === 'object'
    ? String((s.category as Record<string, unknown>).categoryName || (s.category as Record<string, unknown>).name || '')
    : '';
  return {
    id,
    seriesId: id,
    title: String(s.series_name || s.title || s.name || 'Practice Test').trim(),
    questions,
    marks,
    negativeMarks: negRaw,
    durationMins,
    isFree: Boolean(s.isFree ?? s.is_free ?? true),
    isBought: Boolean(s.is_buy === 1 || s.is_buy === true || s.isBought),
    isAttempted: Boolean(s.is_attempted === 1 || s.is_attempted === true || s.status === 'done' || s.paperStatus === 'done' || (s.attempted_count && Number(s.attempted_count) > 0)),
    attemptedCount: Number(s.attempted_count ?? s.attemptedCount ?? 0) || 0,
    maxAttemptLimit: Number(s.max_attempted_limit ?? s.maxAttemptLimit ?? 0) || 0,
    isPause: Boolean(s.is_pause === 1 || s.is_pause === true || s.status === 'paused'),
    isRegistered: Boolean(s.isRegistered ?? s.is_registered ?? false),
    bestScore: typeof s.bestScore === 'number' ? s.bestScore : null,
    score: typeof s.score === 'number' ? s.score : null,
    answered: typeof s.answered === 'number' ? s.answered : null,
    customTag: s.customTag ? String(s.customTag) : s.tag ? String(s.tag) : undefined,
    year: s.year ? Number(s.year) : undefined,
    shift: s.shift ? Number(s.shift) : undefined,
    date: s.date ? String(s.date) : s.live_from_date ? String(s.live_from_date) : undefined,
    liveFrom: s.live_from_date ? String(s.live_from_date) : undefined,
    liveTo: s.live_to_date ? String(s.live_to_date) : undefined,
    examName: s.examName ? String(s.examName) : catName || mainCat || undefined,
    mainCategoryName: mainCat || undefined,
    testType: String(s.main_tab || s.test_type || fallbackType),
    isBilingual: Boolean(s.is_bi_langual || (Array.isArray(s.languages) && s.languages.includes('hi')) || (Array.isArray(s.paperLanguages) && s.paperLanguages.includes('hi'))),
    languages: Array.isArray(s.languages)
      ? s.languages.map(String)
      : Array.isArray(s.paperLanguages)
      ? s.paperLanguages.map(String)
      : s.is_bi_langual
      ? ['en', 'hi']
      : ['en'],
    status: s.status ? String(s.status) : undefined,
    pattern: s.pattern ? String(s.pattern) : undefined
  };
}

function getEffectiveNegativeMark(positiveMarks: number, rawNeg: number | string | undefined): number {
  const neg = Number(rawNeg ?? 0);
  if (!Number.isFinite(neg) || neg <= 0) return 0;
  // Vidyagram stores negative_marks either as a percentage (e.g. 25, 33.333, 50) OR as absolute marks (e.g. 0.25, 0.5)
  if (neg > 1 && positiveMarks > 0) {
    return Number(((positiveMarks * neg) / 100).toFixed(4));
  }
  return neg;
}

function flattenQuestionSections(rawSections: unknown): Array<{
  sectionId: string;
  sectionName: string;
  sectionTimeMins: number;
  seriesTimeMins: number;
  seriesName: string;
  isBilingual: boolean;
  questions: Array<Record<string, unknown>>;
}> {
  if (!Array.isArray(rawSections)) return [];
  return rawSections
    .filter((sec): sec is Record<string, unknown> => Boolean(sec && typeof sec === 'object'))
    .map((sec, sIdx) => {
      const secId = String(sec.section_id || sec.sec_id || sec._id || sec.id || `sec_${sIdx}`);
      const secName = String(sec.section_name || sec.name || `Section ${sIdx + 1}`);
      const allQ = sec.all_questions;
      let qList: Array<Record<string, unknown>> = [];
      if (Array.isArray(allQ)) {
        qList = allQ.filter((q): q is Record<string, unknown> => Boolean(q && typeof q === 'object'));
      } else if (allQ && typeof allQ === 'object') {
        const mapObj = allQ as Record<string, unknown>;
        const direct = mapObj[secId];
        if (Array.isArray(direct)) {
          qList = direct.filter((q): q is Record<string, unknown> => Boolean(q && typeof q === 'object'));
        } else {
          for (const val of Object.values(mapObj)) {
            if (Array.isArray(val)) {
              qList.push(...val.filter((q): q is Record<string, unknown> => Boolean(q && typeof q === 'object')));
            }
          }
        }
      }
      return {
        sectionId: secId,
        sectionName: secName,
        sectionTimeMins: Number(sec.section_time || 0) || 0,
        seriesTimeMins: Number(sec.series_time || 0) || 0,
        seriesName: String(sec.series_name || ''),
        isBilingual: Boolean(sec.is_bi_langual),
        questions: qList
      };
    });
}

function normalizeQuestionItem(q: Record<string, unknown>, sectionId: string, includeSolution = false) {
  const qid = String(q.qid || q._id || q.id || '').trim();
  const posMarks = Number(q.marks ?? q.positive_marks ?? 1) || 1;
  const negMarks = getEffectiveNegativeMark(posMarks, q.negative_marks as number | string | undefined);
  const optionsEn: string[] = [];
  const optionsHi: string[] = [];
  for (let i = 1; i <= 6; i++) {
    const en = q[`option_en_${i}`] ?? q[`q${i}_en`];
    const hi = q[`option_hi_${i}`] ?? q[`q${i}_hi`];
    if (en !== undefined && en !== null && String(en).trim() !== '') {
      optionsEn.push(String(en));
      optionsHi.push(hi !== undefined && hi !== null && String(hi).trim() !== '' ? String(hi) : String(en));
    } else if (hi !== undefined && hi !== null && String(hi).trim() !== '') {
      optionsEn.push(String(hi));
      optionsHi.push(String(hi));
    }
  }
  const base = {
    qid,
    secId: String(q.sec_id || sectionId),
    topicId: String(q.topic_id || ''),
    quesType: String(q.quesType || q.answerType || q.answer_type || 'single_choice'),
    marks: posMarks,
    negativeMarks: negMarks,
    rawNegativeMarks: Number(q.negative_marks ?? 0) || 0,
    questionEn: String(q.question_en || q.question || ''),
    questionHi: String(q.question_hi || q.question_en || q.question || ''),
    optionsEn,
    optionsHi,
    passageEn: q.comprehension_en ? String(q.comprehension_en) : undefined,
    passageHi: q.comprehension_hi ? String(q.comprehension_hi) : undefined
  };
  if (includeSolution) {
    return {
      ...base,
      answerEn: String(q.answer_en ?? q.answer ?? '').trim(),
      answerHi: String(q.answer_hi ?? q.answer_en ?? q.answer ?? '').trim(),
      solutionEn: String(q.solution_en || q.solution || ''),
      solutionHi: String(q.solution_hi || q.solution_en || q.solution || '')
    };
  }
  return base;
}

app.get('/api/tests/categories', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/packages/user/test-series/main-categories`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/test_categories' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: Array<Record<string, unknown>> } | null;
    const list = Array.isArray(json?.data) ? json.data : [];
    const categories = list.map((c) => ({
      id: String(c.main_cat_id || c._id || c.id || ''),
      name: String(c.main_category || c.name || 'Category'),
      logo: wrapImgProxy(String(c.logo || '')),
      packageCount: Number(c.packageCount || 0) || 0
    })).filter((c) => c.id);
    return res.json({ categories });
  } catch (err: unknown) {
    return res.status(502).json({ categories: [], error: (err as Error).message || 'Failed to load test categories.' });
  }
});

app.get('/api/tests/packages', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const mainCatId = String(req.query.main_cat_id || '').trim();
  const params = new URLSearchParams();
  if (session?.userId) params.set('user_id', session.userId);
  if (mainCatId) params.set('main_cat_id', mainCatId);

  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/packages/user/test-series?${params.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 15000, maxRetries: 2, label: 'vidyagram/test_packages' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: Array<Record<string, unknown>> } | null;
    const rawList = Array.isArray(json?.data) ? json.data : [];
    const packages = rawList
      .map((p) => ({
        id: String(p.id || p._id || ''),
        name: String(p.packageName || p.name || 'Test Series'),
        image: wrapImgProxy(String(p.packageImage || p.image || '')),
        description: p.description ? String(p.description) : '',
        price: p.price !== null && p.price !== undefined ? Number(p.price) : null,
        isFree: Boolean(p.isFree),
        isBought: Boolean(p.is_buy === 1 || p.is_buy === true),
        isCombo: Boolean(p.isCombo),
        comboPackages: Array.isArray(p.comboPackages) ? p.comboPackages : [],
        customTag: p.customTag ? String(p.customTag) : undefined,
        mainCategoryId: p.mainCategoryId ? String(p.mainCategoryId) : '',
        testCount: Number(p.testCount || 0) || 0,
        freeCount: Number(p.freeCount || 0) || 0,
        attemptPercentage: Number(p.attemptPercentage || 0) || 0,
        tabs: Array.isArray(p.tabs) ? p.tabs : [],
        languages: Array.isArray(p.languages) ? p.languages.map(String) : ['en']
      }))
      .filter((p) => p.id);
    return res.json({ packages, total: packages.length });
  } catch (err: unknown) {
    return res.status(502).json({ packages: [], total: 0, error: (err as Error).message || 'Failed to load test series packages.' });
  }
});

app.get('/api/tests/package/:packageId/tabs', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const packageId = String(req.params.packageId || '').trim();
  if (!packageId) return res.status(400).json({ error: 'packageId is required' });

  const q = new URLSearchParams({ withPackage: '1' });
  if (req.query.stage) q.set('stage', String(req.query.stage));
  if (req.query.kind) q.set('kind', String(req.query.kind));

  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/packages/package-tabs/${encodeURIComponent(packageId)}?${q.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/package_tabs' }
    );
    const json = (await upstream.json().catch(() => null)) as {
      data?: string[];
      types?: Array<{ value: string; label: string }>;
      sections?: Array<{ stage: string; kind: string; count: number }>;
      package?: Record<string, unknown>;
    } | null;
    return res.json({
      tabs: Array.isArray(json?.data) ? json.data : [],
      types: Array.isArray(json?.types) ? json.types : [],
      sections: Array.isArray(json?.sections) ? json.sections : [],
      package: json?.package || null
    });
  } catch (err: unknown) {
    return res.status(502).json({ tabs: [], types: [], sections: [], error: (err as Error).message });
  }
});

app.post('/api/tests/package/:packageId/series', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ error: 'Cross-origin request blocked.' });
  const session = resolveOptionalTestSession(req);
  const packageId = String(req.params.packageId || '').trim();
  if (!packageId) return res.status(400).json({ error: 'packageId is required' });

  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const testSlug = String(body.testType || 'test-series').trim() || 'test-series';
  const payload: Record<string, unknown> = {
    packageId,
    start: Number(body.start || 0) || 0,
    limit: Math.min(Math.max(Number(body.limit || 25) || 25, 1), 100),
    customTag: String(body.customTag || 'all').trim() || 'all',
    userId: session?.userId || '',
    status: String(body.status || 'all').trim() || 'all',
    q: String(body.q || '').trim(),
    withCounts: true
  };
  if (body.type !== undefined && body.type !== '' && body.type !== 'all') payload.type = String(body.type);
  if (body.stage) payload.stage = String(body.stage);
  if (body.kind) payload.kind = String(body.kind);

  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/package/${encodeURIComponent(testSlug)}`,
      (headers) => ({ method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }),
      { timeoutMs: 15000, maxRetries: 2, label: 'vidyagram/package_series' }
    );
    const json = (await upstream.json().catch(() => null)) as {
      data?: {
        series?: Array<Record<string, unknown>>;
        total?: number;
        hasMore?: boolean;
        counts?: Record<string, unknown>;
        tabCounts?: Array<{ tag: string; count: number }>;
      };
    } | null;
    const rawSeries = Array.isArray(json?.data?.series) ? json.data.series : [];
    const tests = rawSeries.map((item) => normalizeSeriesItem(item, testSlug)).filter((x): x is NonNullable<typeof x> => x !== null);
    return res.json({
      tests,
      total: Number(json?.data?.total ?? tests.length) || 0,
      hasMore: Boolean(json?.data?.hasMore),
      counts: json?.data?.counts || null,
      tabCounts: Array.isArray(json?.data?.tabCounts) ? json.data.tabCounts : []
    });
  } catch (err: unknown) {
    return res.status(502).json({ tests: [], total: 0, hasMore: false, error: (err as Error).message });
  }
});

app.get('/api/tests/live', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/live-test`,
      (headers) => ({
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: session?.userId || '', customer_id: VIDYAGRAM_CUSTOMER_ID })
      }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/live_tests' }
    );
    const json = (await upstream.json().catch(() => null)) as {
      data?: { live?: Array<Record<string, unknown>>; upcoming?: Array<Record<string, unknown>>; previous?: Array<Record<string, unknown>> };
    } | null;
    const live = (Array.isArray(json?.data?.live) ? json.data.live : []).map((t) => normalizeSeriesItem(t, 'live-test')).filter(Boolean);
    const upcoming = (Array.isArray(json?.data?.upcoming) ? json.data.upcoming : []).map((t) => normalizeSeriesItem(t, 'live-test')).filter(Boolean);
    const previous = (Array.isArray(json?.data?.previous) ? json.data.previous : []).map((t) => normalizeSeriesItem(t, 'live-test')).filter(Boolean);
    return res.json({ live, upcoming, previous });
  } catch (err: unknown) {
    return res.status(502).json({ live: [], upcoming: [], previous: [], error: (err as Error).message });
  }
});

app.post('/api/tests/live/register', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ success: false, msg: 'Cross-origin request blocked.' });
  const session = resolveSessionFromReq(req);
  if (!session) return res.status(401).json({ success: false, msg: 'Please sign in first.' });
  const seriesId = String((req.body as Record<string, unknown>)?.seriesId || '').trim();
  if (!seriesId) return res.status(400).json({ success: false, msg: 'seriesId required' });
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/live-test/register`,
      (headers) => ({
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: session.userId, seriesId })
      }),
      { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/live_register' }
    );
    const json = await upstream.json().catch(() => ({}));
    return res.status(upstream.ok ? 200 : 400).json({ success: upstream.ok, ...(json as object) });
  } catch (err: unknown) {
    return res.status(502).json({ success: false, msg: (err as Error).message });
  }
});

app.post('/api/tests/live/unregister', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ success: false, msg: 'Cross-origin request blocked.' });
  const session = resolveSessionFromReq(req);
  if (!session) return res.status(401).json({ success: false, msg: 'Please sign in first.' });
  const seriesId = String((req.body as Record<string, unknown>)?.seriesId || '').trim();
  if (!seriesId) return res.status(400).json({ success: false, msg: 'seriesId required' });
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/live-test/unregister`,
      (headers) => ({
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: session.userId, seriesId })
      }),
      { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/live_unregister' }
    );
    const json = await upstream.json().catch(() => ({}));
    return res.status(upstream.ok ? 200 : 400).json({ success: upstream.ok, ...(json as object) });
  } catch (err: unknown) {
    return res.status(502).json({ success: false, msg: (err as Error).message });
  }
});

app.get('/api/tests/daily-quiz', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const dateStr = String(req.query.date || new Date().toISOString().slice(0, 10)).trim();
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/daily-quiz`,
      (headers) => ({
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ date: dateStr, userId: session?.userId || '' })
      }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/daily_quiz' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: Array<Record<string, unknown>> } | null;
    const rawList = Array.isArray(json?.data) ? json.data : [];
    const quizzes = rawList.map((q) => normalizeSeriesItem(q, 'daily-quiz')).filter(Boolean);
    return res.json({ date: dateStr, quizzes });
  } catch (err: unknown) {
    return res.status(502).json({ date: dateStr, quizzes: [], error: (err as Error).message });
  }
});

app.get('/api/tests/pyq', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/pyq`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/pyq' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: Record<string, unknown> } | null;
    return res.json(json?.data || { boards: [] });
  } catch (err: unknown) {
    return res.status(502).json({ boards: [], error: (err as Error).message });
  }
});

app.get('/api/tests/pyq/papers', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const qs = new URLSearchParams();
  for (const key of ['examId', 'boardId', 'type', 'tag', 'status', 'q', 'start', 'limit']) {
    const val = req.query[key];
    if (val !== undefined && val !== '') qs.set(key, String(val));
  }
  if (!qs.has('limit')) qs.set('limit', '30');
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/pyq/papers?${qs.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/pyq_papers' }
    );
    const json = (await upstream.json().catch(() => null)) as {
      data?: { total?: number; hasMore?: boolean; papers?: Array<Record<string, unknown>>; counts?: Record<string, unknown> };
    } | null;
    const raw = Array.isArray(json?.data?.papers) ? json.data.papers : [];
    const tests = raw.map((p) => normalizeSeriesItem(p, 'previous-year-paper')).filter(Boolean);
    return res.json({
      tests,
      total: Number(json?.data?.total ?? tests.length) || 0,
      hasMore: Boolean(json?.data?.hasMore),
      counts: json?.data?.counts || null
    });
  } catch (err: unknown) {
    return res.status(502).json({ tests: [], total: 0, hasMore: false, error: (err as Error).message });
  }
});

app.get('/api/tests/chapter', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const qs = new URLSearchParams();
  if (req.query.mainCategoryId) qs.set('mainCategoryId', String(req.query.mainCategoryId));
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/chapter-tests?${qs.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/chapter_tests' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: Record<string, unknown> } | null;
    return res.json(json?.data || { boards: [], subjects: [], chapters: [] });
  } catch (err: unknown) {
    return res.status(502).json({ boards: [], subjects: [], chapters: [], error: (err as Error).message });
  }
});

app.get('/api/tests/chapter/list', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const qs = new URLSearchParams();
  for (const key of ['mainCategoryId', 'subjectId', 'chapterId', 'status', 'q', 'start', 'limit']) {
    const val = req.query[key];
    if (val !== undefined && val !== '') qs.set(key, String(val));
  }
  if (!qs.has('limit')) qs.set('limit', '30');
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/chapter-tests/list?${qs.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/chapter_list' }
    );
    const json = (await upstream.json().catch(() => null)) as {
      data?: { total?: number; hasMore?: boolean; tests?: Array<Record<string, unknown>>; counts?: Record<string, unknown> };
    } | null;
    const raw = Array.isArray(json?.data?.tests) ? json.data.tests : [];
    const tests = raw.map((t) => normalizeSeriesItem(t, 'chapter-test')).filter(Boolean);
    return res.json({
      tests,
      total: Number(json?.data?.total ?? tests.length) || 0,
      hasMore: Boolean(json?.data?.hasMore),
      counts: json?.data?.counts || null
    });
  } catch (err: unknown) {
    return res.status(502).json({ tests: [], total: 0, hasMore: false, error: (err as Error).message });
  }
});

app.get('/api/tests/sectional', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const qs = new URLSearchParams();
  if (req.query.mainCategoryId) qs.set('mainCategoryId', String(req.query.mainCategoryId));
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/sectional-tests?${qs.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/sectional_tests' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: Record<string, unknown> } | null;
    return res.json(json?.data || { boards: [], sections: [], exams: [] });
  } catch (err: unknown) {
    return res.status(502).json({ boards: [], sections: [], exams: [], error: (err as Error).message });
  }
});

app.get('/api/tests/sectional/tests', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const qs = new URLSearchParams();
  for (const key of ['mainCategoryId', 'sectionId', 'start', 'limit']) {
    const val = req.query[key];
    if (val !== undefined && val !== '') qs.set(key, String(val));
  }
  if (!qs.has('limit')) qs.set('limit', '30');
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/sectional-tests/tests?${qs.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/sectional_rows' }
    );
    const json = (await upstream.json().catch(() => null)) as {
      data?: { total?: number; hasMore?: boolean; tests?: Array<Record<string, unknown>> };
    } | null;
    const raw = Array.isArray(json?.data?.tests) ? json.data.tests : [];
    const tests = raw.map((t) => normalizeSeriesItem(t, 'sectional-test')).filter(Boolean);
    return res.json({
      tests,
      total: Number(json?.data?.total ?? tests.length) || 0,
      hasMore: Boolean(json?.data?.hasMore)
    });
  } catch (err: unknown) {
    return res.status(502).json({ tests: [], total: 0, hasMore: false, error: (err as Error).message });
  }
});

app.get('/api/tests/attempted', async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) return res.json({ tests: [], requiresLogin: true });
  try {
    const [myRes, attRes] = await Promise.all([
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/user-test/my-practice?filter=all&start=0&limit=50`,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/my_practice' }
      ).catch(() => null),
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/user-test/attempted-by-types`,
        (headers) => ({
          method: 'POST',
          headers: { ...headers, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            test_types: ['test-series', 'live-test', 'daily-quiz', 'previous-year-paper', 'chapter-test', 'sectional-test'],
            start: 0,
            limit: 50,
            userId: session.userId
          })
        }),
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/attempted_by_types' }
      ).catch(() => null)
    ]);

    const out: Array<Record<string, unknown>> = [];
    const seen = new Set<string>();
    const collect = (arr: unknown) => {
      if (!Array.isArray(arr)) return;
      for (const item of arr) {
        if (!item || typeof item !== 'object') continue;
        const norm = normalizeSeriesItem(item as Record<string, unknown>, 'test-series');
        if (!norm || seen.has(norm.id)) continue;
        seen.add(norm.id);
        out.push({ ...norm, isAttempted: true });
      }
    };

    if (myRes?.ok) {
      const mj = (await myRes.json().catch(() => null)) as { data?: unknown } | null;
      const d = mj?.data as { tests?: unknown; items?: unknown; series?: unknown } | unknown[] | undefined;
      if (Array.isArray(d)) collect(d);
      else collect(d?.tests || d?.items || d?.series);
    }
    if (attRes?.ok) {
      const aj = (await attRes.json().catch(() => null)) as { data?: unknown } | null;
      const d = aj?.data as { tests?: unknown; series?: unknown; attempted?: unknown } | unknown[] | undefined;
      if (Array.isArray(d)) collect(d);
      else collect(d?.tests || d?.series || d?.attempted);
    }
    return res.json({ tests: out });
  } catch (err: unknown) {
    return res.status(502).json({ tests: [], error: (err as Error).message });
  }
});

app.get('/api/tests/:seriesId/instructions', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const seriesId = String(req.params.seriesId || '').trim();
  if (!seriesId) return res.status(400).json({ error: 'seriesId required' });
  try {
    const [insRes, detRes] = await Promise.all([
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/instructions/series/${encodeURIComponent(seriesId)}`,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/test_instructions' }
      ).catch(() => null),
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/series/user-test-details/${encodeURIComponent(seriesId)}`,
        (headers) => ({ headers }),
        { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/test_details' }
      ).catch(() => null)
    ]);
    const insJson = insRes?.ok ? ((await insRes.json().catch(() => null)) as { data?: Record<string, unknown> } | null) : null;
    const detJson = detRes?.ok ? ((await detRes.json().catch(() => null)) as { data?: Record<string, unknown> } | null) : null;
    return res.json({
      instructions: insJson?.data || null,
      details: detJson?.data || null
    });
  } catch (err: unknown) {
    return res.status(502).json({ instructions: null, details: null, error: (err as Error).message });
  }
});

app.get('/api/tests/:seriesId/questions', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const seriesId = String(req.params.seriesId || '').trim();
  if (!seriesId) return res.status(400).json({ error: 'seriesId required' });
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/questions/${encodeURIComponent(seriesId)}`,
      (headers) => ({ headers }),
      { timeoutMs: 18000, maxRetries: 2, label: 'vidyagram/test_questions' }
    );
    const json = (await upstream.json().catch(() => null)) as { state?: number; message?: string; msg?: string; data?: unknown } | null;
    if (!upstream.ok || !json?.data) {
      return res.status(upstream.ok ? 404 : upstream.status).json({
        sections: [],
        error: json?.message || json?.msg || 'Unable to load test questions.'
      });
    }
    const rawSections = flattenQuestionSections(json.data);
    const sections = rawSections.map((sec) => ({
      sectionId: sec.sectionId,
      sectionName: sec.sectionName,
      sectionTimeMins: sec.sectionTimeMins,
      seriesTimeMins: sec.seriesTimeMins,
      seriesName: sec.seriesName,
      isBilingual: sec.isBilingual,
      questions: sec.questions.map((q) => normalizeQuestionItem(q, sec.sectionId, false)).filter((q) => q.qid)
    })).filter((sec) => sec.questions.length > 0);
    return res.json({
      seriesId,
      title: rawSections[0]?.seriesName || '',
      durationMins: rawSections[0]?.seriesTimeMins || sections.reduce((sum, s) => sum + (s.sectionTimeMins || 0), 0) || 60,
      isBilingual: sections.some((s) => s.isBilingual),
      sections,
      totalQuestions: sections.reduce((sum, s) => sum + s.questions.length, 0)
    });
  } catch (err: unknown) {
    return res.status(502).json({ sections: [], error: (err as Error).message || 'Failed to fetch questions.' });
  }
});

app.get('/api/tests/:seriesId/solutions', async (req: Request, res: Response) => {
  const session = resolveOptionalTestSession(req);
  const seriesId = String(req.params.seriesId || '').trim();
  if (!seriesId) return res.status(400).json({ error: 'seriesId required' });
  try {
    const upstream = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/solution-questions/${encodeURIComponent(seriesId)}`,
      (headers) => ({ headers }),
      { timeoutMs: 18000, maxRetries: 2, label: 'vidyagram/test_solutions' }
    );
    const json = (await upstream.json().catch(() => null)) as { data?: unknown; message?: string; msg?: string } | null;
    if (!upstream.ok || !json?.data) {
      return res.status(upstream.ok ? 404 : upstream.status).json({
        sections: [],
        error: json?.message || json?.msg || 'Solutions are not available yet.'
      });
    }
    const rawSections = flattenQuestionSections(json.data);
    const sections = rawSections.map((sec) => ({
      sectionId: sec.sectionId,
      sectionName: sec.sectionName,
      sectionTimeMins: sec.sectionTimeMins,
      seriesTimeMins: sec.seriesTimeMins,
      seriesName: sec.seriesName,
      isBilingual: sec.isBilingual,
      questions: sec.questions.map((q) => normalizeQuestionItem(q, sec.sectionId, true)).filter((q) => q.qid)
    })).filter((sec) => sec.questions.length > 0);
    return res.json({
      seriesId,
      title: rawSections[0]?.seriesName || '',
      sections,
      totalQuestions: sections.reduce((sum, s) => sum + s.questions.length, 0)
    });
  } catch (err: unknown) {
    return res.status(502).json({ sections: [], error: (err as Error).message || 'Failed to fetch solutions.' });
  }
});

app.post('/api/tests/:seriesId/submit', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) return res.status(403).json({ error: 'Cross-origin request blocked.' });
  const session = resolveOptionalTestSession(req);
  const seriesId = String(req.params.seriesId || '').trim();
  if (!seriesId) return res.status(400).json({ error: 'seriesId required' });

  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as {
    answers?: Record<string, string>;
    marked?: Record<string, boolean>;
    visited?: Record<string, boolean>;
    questionTimes?: Record<string, number>;
    timeSpentSecs?: number;
    totalTimeMins?: number;
    testType?: string;
    packageId?: string;
    courseId?: string;
  };
  const answers = body.answers && typeof body.answers === 'object' ? body.answers : {};
  const marked = body.marked && typeof body.marked === 'object' ? body.marked : {};
  const questionTimes = body.questionTimes && typeof body.questionTimes === 'object' ? body.questionTimes : {};
  const timeSpentSecs = Math.max(0, Number(body.timeSpentSecs || 0) || 0);
  const totalTimeMins = Math.max(1, Number(body.totalTimeMins || 60) || 60);

  try {
    // 1. Fetch solution questions to compute verified score, section breakdown & answers
    const solRes = await fetchTestUpstream(
      session,
      `${VIDYAGRAM_API_BASE}/series/solution-questions/${encodeURIComponent(seriesId)}`,
      (headers) => ({ headers }),
      { timeoutMs: 18000, maxRetries: 2, label: 'vidyagram/submit_solutions' }
    );
    const solJson = (await solRes.json().catch(() => null)) as { data?: unknown } | null;
    const rawSections = flattenQuestionSections(solJson?.data);

    let totalQuestions = 0;
    let totalMarks = 0;
    let score = 0;
    let correct = 0;
    let incorrect = 0;
    let unattempted = 0;

    const allAnswerData: Array<Record<string, unknown>> = [];
    const allNotAnswerData: Array<Record<string, unknown>> = [];
    const allMarkedData: Array<Record<string, unknown>> = [];
    const allSections: string[] = [];
    const sectionBreakdown: Array<{
      sectionId: string;
      sectionName: string;
      total: number;
      correct: number;
      incorrect: number;
      unattempted: number;
      score: number;
      maxMarks: number;
    }> = [];

    const normalizedSections = rawSections.map((sec) => {
      allSections.push(sec.sectionName);
      let sCorrect = 0;
      let sIncorrect = 0;
      let sUnattempted = 0;
      let sScore = 0;
      let sMax = 0;

      const normQs = sec.questions.map((q) => {
        const nq = normalizeQuestionItem(q, sec.sectionId, true) as ReturnType<typeof normalizeQuestionItem> & {
          answerEn: string;
          answerHi: string;
          solutionEn: string;
          solutionHi: string;
        };
        if (!nq.qid) return null;
        totalQuestions++;
        totalMarks += nq.marks;
        sMax += nq.marks;

        const userAns = String(answers[nq.qid] || '').trim();
        const qTime = Number(questionTimes[nq.qid] || 0) || 0;
        const correctAns = String(nq.answerEn || nq.answerHi || '').trim();

        if (userAns) {
          allAnswerData.push({
            q_id: nq.qid,
            q_ans: userAns,
            q_time: qTime,
            sec_id: nq.secId,
            topic_id: nq.topicId,
            answer_type: nq.quesType
          });
          if (correctAns && userAns === correctAns) {
            correct++;
            sCorrect++;
            score += nq.marks;
            sScore += nq.marks;
          } else {
            incorrect++;
            sIncorrect++;
            score -= nq.negativeMarks;
            sScore -= nq.negativeMarks;
          }
        } else if (marked[nq.qid]) {
          unattempted++;
          sUnattempted++;
          allMarkedData.push({ q_id: nq.qid, q_time: qTime, sec_id: nq.secId, answer_type: nq.quesType });
        } else {
          unattempted++;
          sUnattempted++;
          allNotAnswerData.push({ q_id: nq.qid, q_time: qTime, q_ans: 0, sec_id: nq.secId, answer_type: nq.quesType });
        }
        return nq;
      }).filter((x): x is NonNullable<typeof x> => x !== null);

      sectionBreakdown.push({
        sectionId: sec.sectionId,
        sectionName: sec.sectionName,
        total: normQs.length,
        correct: sCorrect,
        incorrect: sIncorrect,
        unattempted: sUnattempted,
        score: Number(sScore.toFixed(2)),
        maxMarks: Number(sMax.toFixed(2))
      });

      return {
        sectionId: sec.sectionId,
        sectionName: sec.sectionName,
        sectionTimeMins: sec.sectionTimeMins,
        seriesTimeMins: sec.seriesTimeMins,
        seriesName: sec.seriesName,
        isBilingual: sec.isBilingual,
        questions: normQs
      };
    });

    // 2. Also attempt upstream save to Vidyagram account (non-blocking if upstream rejects)
    let syncedToVidyagram = false;
    let attemptNumber: number | null = null;
    if (session?.token) {
      try {
        const totalTimeSecs = totalTimeMins * 60;
        const savePayload: Record<string, unknown> = {
          userId: session.userId,
          seriesId,
          totalTime: Math.max(0, totalTimeSecs - timeSpentSecs),
          test_total_time: totalTimeSecs,
          time_spent: timeSpentSecs,
          totalQuestions: allAnswerData.length,
          allSections,
          allAnswerData,
          allNotAnswerData,
          allMarkedData,
          allsaveData: '',
          test_type: body.testType || 'test-series'
        };
        if (body.packageId) savePayload.packageId = body.packageId;
        if (body.courseId) savePayload.courseId = body.courseId;

        const saveRes = await fetchTestUpstream(
          session,
          `${VIDYAGRAM_API_BASE}/user-test/save`,
          (headers) => ({ method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify(savePayload) }),
          { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/user_test_save' }
        );
        const saveJson = (await saveRes.json().catch(() => null)) as { state?: number; data?: { attempt?: number; attemptCount?: number } } | null;
        if (saveRes.ok && (!saveJson?.state || Number(saveJson.state) === 200)) {
          syncedToVidyagram = true;
          attemptNumber = Number(saveJson?.data?.attempt || saveJson?.data?.attemptCount || 1) || 1;
        }
      } catch {}
    }

    const attempted = correct + incorrect;
    const accuracy = attempted > 0 ? Number(((correct / attempted) * 100).toFixed(1)) : 0;

    return res.json({
      success: true,
      syncedToVidyagram,
      attemptNumber,
      summary: {
        totalQuestions,
        totalMarks: Number(totalMarks.toFixed(2)),
        score: Number(score.toFixed(2)),
        correct,
        incorrect,
        unattempted,
        attempted,
        accuracy,
        timeSpentSecs
      },
      sectionBreakdown,
      solutions: normalizedSections
    });
  } catch (err: unknown) {
    return res.status(502).json({ success: false, error: (err as Error).message || 'Failed to submit test.' });
  }
});

app.get('/api/tests/:seriesId/result', async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) return res.status(401).json({ error: 'Please sign in first.' });
  const seriesId = String(req.params.seriesId || '').trim();
  const attempt = String(req.query.attempt || '1').trim() || '1';
  if (!seriesId) return res.status(400).json({ error: 'seriesId required' });
  try {
    const [resUpstream, rankUpstream, userSolUpstream] = await Promise.all([
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/user-test/get-result/${encodeURIComponent(session.userId)}/${encodeURIComponent(seriesId)}/${encodeURIComponent(attempt)}`,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/get_result' }
      ).catch(() => null),
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/user-test/rank-data/${encodeURIComponent(session.userId)}/${encodeURIComponent(seriesId)}/${encodeURIComponent(attempt)}`,
        (headers) => ({ headers }),
        { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/rank_data' }
      ).catch(() => null),
      fetchTestUpstream(
        session,
        `${VIDYAGRAM_API_BASE}/user-test/user-solution-new/${encodeURIComponent(session.userId)}/${encodeURIComponent(seriesId)}/${encodeURIComponent(attempt)}`,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/user_solution' }
      ).catch(() => null)
    ]);
    const resultData = resUpstream?.ok ? await resUpstream.json().catch(() => null) : null;
    const rankData = rankUpstream?.ok ? await rankUpstream.json().catch(() => null) : null;
    const userSolData = userSolUpstream?.ok ? await userSolUpstream.json().catch(() => null) : null;
    return res.json({
      result: (resultData as { data?: unknown } | null)?.data || resultData,
      rank: (rankData as { data?: unknown } | null)?.data || rankData,
      userSolution: (userSolData as { data?: unknown } | null)?.data || userSolData
    });
  } catch (err: unknown) {
    return res.status(502).json({ error: (err as Error).message });
  }
});

async function detectStreamType(streamUrl: string): Promise<'hls' | 'mp4'> {
  if (/\.m3u8(\?|#|$)/i.test(streamUrl)) return 'hls';
  if (/\.(mp4|webm|mkv|mov|mp3|m4a|aac|ogg|wav|opus|flac)(\?|#|$)/i.test(streamUrl)) return 'mp4';
  try {
    const probe = await fetchWithTimeout(streamUrl, { method: 'GET', headers: { Origin: VIDYAGRAM_SITE_URL, Referer: `${VIDYAGRAM_SITE_URL}/`, Range: 'bytes=0-255' } }, 5000);
    const ct = (probe.headers.get('content-type') || '').toLowerCase();
    if (ct.includes('mpegurl') || ct.includes('m3u8')) return 'hls';
    if (ct.startsWith('video/') || ct.startsWith('audio/')) return 'mp4';
    const text = await probe.text().catch(() => '');
    if (text.trimStart().startsWith('#EXTM3U')) return 'hls';
  } catch {}
  return 'hls';
}

app.get(['/api/video_details', '/get/fetchVideoDetailsById'], async (req: Request, res: Response) => {
  const { session, reason } = resolveSessionDetailsFromReq(req);
  if (!session) {
    if (reason === 'invalid') clearSessionCookie(res, req);
    return res.status(401).json({ success: false, sessionExpired: true, error: 'Please sign in first.' });
  }
  await tryRefreshSessionToken(session, false);

  const courseId = String(req.query.course_id || req.query.batch_id || '').trim();
  const videoId = String(req.query.video_id || '').trim();
  const forceRefresh = req.query.force === '1';
  if (!courseId || !videoId) return res.status(400).json({ success: false, error: 'course_id and video_id are required' });

  const access = await verifyBatchAccess(session, courseId);
  if (!access.allowed) return res.status(access.status).json({ success: false, error: access.error });

  const batchMeta = getBatchVideoRecord(courseId, videoId) || findEnrolledBatchVideoRecord(session.userId, videoId);
  const memMeta = classMetaCache.get(`${courseId}_${videoId}`);
  const resolvedYtUrl = batchMeta?.ytUrl || memMeta?.ytUrl || '';
  const resolvedDirectUrl = batchMeta?.directUrl || memMeta?.directUrl || '';
  const resolvedPdfUrl = batchMeta?.pdfUrl || memMeta?.pdfUrl || '';
  const resolvedTitle = batchMeta?.title || memMeta?.title || 'Lecture Video';

  if (resolvedYtUrl) {
    const ytId = extractYoutubeId(resolvedYtUrl);
    if (ytId) return res.json({ success: true, video_id: videoId, course_id: courseId, batch_id: courseId, title: resolvedTitle, stream_type: 'youtube', decoded_video_link: ytId, decoded_pdf_link: resolvedPdfUrl || null });
  }

  const playbackKey = `${courseId}_${videoId}`;
  const cachedPlayback = !forceRefresh ? playbackCache.get(playbackKey) : undefined;
  if (cachedPlayback && cachedPlayback.expiresAtMs - 60_000 > Date.now()) {
    return res.json({ success: true, video_id: videoId, course_id: courseId, batch_id: courseId, title: resolvedTitle || cachedPlayback.title, stream_type: cachedPlayback.streamType, decoded_video_link: cachedPlayback.streamUrl, file_link: cachedPlayback.streamUrl, qualities: [{ quality: 'Auto', url: cachedPlayback.streamUrl }], decoded_pdf_link: resolvedPdfUrl || null });
  }

  try {
    let upstream = await fetchVidyagramWith401Retry(session, `${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/playback`, (headers) => ({ headers }), { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/playback', logTextBody: false });
    if (upstream.status === 503) return res.status(503).json({ success: false, error: 'Vidyagram lecture server returned 503.' });

    type PlaybackJson = { state?: number; msg?: string; message?: string; url?: string; data?: { url?: string; expiresAt?: string; title?: string } };
    const rawPlaybackText = await upstream.text().catch(() => '');
    let j = parseJsonText<PlaybackJson>(rawPlaybackText);
    if (!j && !resolvedDirectUrl && isCloudflareBlockHtml(upstream.status, upstream.headers.get('content-type') || '', rawPlaybackText)) {
      return res.status(502).json({ success: false, error: getCloudflareBlockMessage(upstream, 'loading this video') });
    }
    if (isUpstreamUnauthorized(upstream.status, j)) {
      const relogState = await reloginSessionWithStoredCreds(session);
      if (relogState === 'ok') {
        upstream = await fetchWith503Retry(`${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/playback`, { headers: buildAuthHeaders(session) }, { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/playback_retry', logTextBody: false });
        j = (await upstream.json().catch(() => null)) as typeof j;
      } else if (!resolvedDirectUrl) {
        const peerHit = await resolvePeerPlaybackStream(courseId, videoId, session.sessionId);
        if (peerHit?.streamUrl) {
          j = { data: { url: peerHit.streamUrl, title: peerHit.title, expiresAt: peerHit.expiresAt } };
        } else {
          return res.status(503).json({ success: false, error: 'Vidyagram session is refreshing. Please retry in a moment.' });
        }
      }
    }

    let streamUrl = String(j?.data?.url || j?.url || '').trim();
    const upstreamMsg = String(j?.msg || j?.message || '').toLowerCase();
    const orderBlocked = /no successful order|not enrolled|forbidden|access denied|purchase/i.test(upstreamMsg);

    if ((!upstream.ok || !streamUrl || orderBlocked) && !resolvedDirectUrl) {
      const peerHit = await resolvePeerPlaybackStream(courseId, videoId, session.sessionId);
      if (peerHit?.streamUrl) {
        streamUrl = peerHit.streamUrl;
        j = {
          ...(j || {}),
          data: {
            ...(j?.data || {}),
            url: peerHit.streamUrl,
            title: peerHit.title || j?.data?.title,
            expiresAt: peerHit.expiresAt || j?.data?.expiresAt
          }
        };
      }
    }

    if ((!upstream.ok || !streamUrl) && resolvedDirectUrl) streamUrl = resolvedDirectUrl;
    if (!streamUrl) return res.status(upstream.status === 404 ? 404 : 502).json({ success: false, error: j?.msg || j?.message || 'Playback unavailable.' });

    const ytId = /youtube\.com|youtu\.be/i.test(streamUrl) ? extractYoutubeId(streamUrl) : '';
    const title = resolvedTitle !== 'Lecture Video' ? resolvedTitle : (j?.data?.title || resolvedTitle);
    if (ytId) return res.json({ success: true, video_id: videoId, course_id: courseId, batch_id: courseId, title, stream_type: 'youtube', decoded_video_link: ytId, decoded_pdf_link: resolvedPdfUrl || null });

    const streamType = await detectStreamType(streamUrl);
    let expiresAtMs = Date.now() + 10 * 60 * 1000;
    if (j?.data?.expiresAt) {
      const parsedExp = Date.parse(j.data.expiresAt);
      if (!Number.isNaN(parsedExp)) expiresAtMs = parsedExp;
    }
    playbackCache.set(playbackKey, { streamUrl, streamType, title, batchId: courseId, videoId, expiresAtMs });
    return res.json({ success: true, video_id: videoId, course_id: courseId, batch_id: courseId, title, stream_type: streamType, decoded_video_link: streamUrl, file_link: streamUrl, qualities: [{ quality: 'Auto', url: streamUrl }], decoded_pdf_link: resolvedPdfUrl || null });
  } catch (err: unknown) {
    return res.status(502).json({ success: false, error: (err as Error).message || 'Failed to resolve playback.' });
  }
});

app.get(['/api/pdf_proxy', '/pdf'], async (req: Request, res: Response) => {
  const { session } = resolveSessionDetailsFromReq(req);
  if (!session) return res.status(401).json({ sessionExpired: true, error: 'Please sign in first.' });
  await tryRefreshSessionToken(session, false);

  const rawUrl = String(req.query.url || '').trim();
  const safeInitialUrl = validateOutboundHttpUrl(rawUrl);
  if (!safeInitialUrl) return res.status(400).json({ error: 'Invalid or blocked url parameter' });

  const batchIdForPdf = String(req.query.batch_id || req.query.course_id || '').trim() || findBatchIdForPdf(rawUrl, session.userId);
  if (batchIdForPdf) {
    const access = await verifyBatchAccess(session, batchIdForPdf);
    if (!access.allowed) return res.status(access.status).json({ error: access.error });
  }

  try {
    let targetPdfUrl = safeInitialUrl.toString();
    let fileName = 'vidyagram_notes.pdf';

    if (targetPdfUrl.startsWith(VIDYAGRAM_API_BASE) && targetPdfUrl.endsWith('/access')) {
      let upstream = await fetchVidyagramWith401Retry(session, targetPdfUrl, (headers) => ({ headers }), { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/pdf_access', logTextBody: false });
      if (upstream.status === 503) return res.status(503).json({ error: 'Vidyagram PDF server returned 503.' });
      type PdfAccessJson = { state?: number; msg?: string; message?: string; data?: { url?: string; fileName?: string } };
      const rawPdfText = await upstream.text().catch(() => '');
      let j = parseJsonText<PdfAccessJson>(rawPdfText);
      if (!j && isCloudflareBlockHtml(upstream.status, upstream.headers.get('content-type') || '', rawPdfText)) {
        return res.status(502).json({ error: getCloudflareBlockMessage(upstream, 'loading this PDF') });
      }
      if (isUpstreamUnauthorized(upstream.status, j)) {
        const relogState = await reloginSessionWithStoredCreds(session);
        if (relogState !== 'ok') {
          return res.status(503).json({ error: 'Vidyagram session is refreshing. Please retry in a moment.' });
        }
        upstream = await fetchWith503Retry(targetPdfUrl, { headers: buildAuthHeaders(session) }, { timeoutMs: 12000, maxRetries: 1, label: 'vidyagram/pdf_access_retry', logTextBody: false });
        j = (await upstream.json().catch(() => null)) as typeof j;
      }
      const resolved = String(j?.data?.url || '').trim();
      if (!upstream.ok || !resolved) return res.status(upstream.status === 403 ? 403 : 404).json({ error: j?.msg || 'PDF not available.' });
      const safeResolved = validateOutboundHttpUrl(resolved);
      if (!safeResolved) return res.status(400).json({ error: 'Blocked PDF target URL.' });
      targetPdfUrl = safeResolved.toString();
      fileName = j?.data?.fileName || fileName;
    }

    const pdfRes = await fetchWith503Retry(targetPdfUrl, { headers: { Referer: `${VIDYAGRAM_SITE_URL}/` } }, { timeoutMs: 25000, maxRetries: 3, label: 'vidyagram/pdf_file', logTextBody: false });
    if (!pdfRes.ok) return res.status(pdfRes.status).json({ error: `Failed to fetch PDF (${pdfRes.status})` });

    const safeFileName = String(fileName || 'vidyagram_notes.pdf').replace(/["\r\n\x00-\x1f\x7f]/g, '').trim() || 'vidyagram_notes.pdf';
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `inline; filename="${safeFileName}"`);
    return res.end(Buffer.from(await pdfRes.arrayBuffer()));
  } catch (err: unknown) {
    return res.status(502).json({ error: (err as Error).message || 'Failed to load PDF.' });
  }
});

app.get(['/video', '/api/video_proxy'], async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) return res.status(401).send('Please sign in first.');

  const rawUrl = String(req.query.url || '').trim();
  const safeStreamUrl = validateOutboundHttpUrl(rawUrl);
  if (!safeStreamUrl) return res.status(400).send('Valid stream url parameter is required');

  const batchIdForStream = String(req.query.batch_id || req.query.course_id || '').trim();
  if (batchIdForStream) {
    const access = await verifyBatchAccess(session, batchIdForStream);
    if (!access.allowed) return res.status(access.status).send(access.error);
  }

  const clientAbort = new AbortController();
  const onResClose = () => {
    if (!res.writableEnded) clientAbort.abort();
  };
  res.on('close', onResClose);

  try {
    const baseHeaders: Record<string, string> = { Origin: VIDYAGRAM_SITE_URL, Referer: `${VIDYAGRAM_SITE_URL}/` };
    if (req.headers.range) baseHeaders.Range = req.headers.range as string;

    let response = await fetchWith503Retry(rawUrl, { headers: baseHeaders }, { timeoutMs: 20000, maxRetries: 3, label: 'video_proxy', logTextBody: false, signal: clientAbort.signal });
    if (response.status === 403) {
      try {
        await response.body?.cancel();
      } catch {}
      const plainHeaders: Record<string, string> = {};
      if (baseHeaders.Range) plainHeaders.Range = baseHeaders.Range;
      response = await fetchWith503Retry(rawUrl, { headers: plainHeaders }, { timeoutMs: 20000, maxRetries: 1, label: 'video_proxy_no_ref', logTextBody: false, signal: clientAbort.signal });
    }

    if (!response.ok) {
      try {
        await response.body?.cancel();
      } catch {}
      return res.status(response.status).send(`Video stream error (${response.status})`);
    }

    const ct = response.headers.get('content-type') || '';
    const rawLen = Number(response.headers.get('content-length') || '0');
    let isPlaylist = ct.includes('mpegurl') || /\.m3u8(\?|#|$)/i.test(rawUrl);
    let playlistBody = '';

    if (isPlaylist) {
      playlistBody = await response.text();
    } else if ((ct.startsWith('text/plain') || (!ct && rawLen > 0 && rawLen < 512 * 1024)) && !/\.(ts|m4s|mp4|webm|aac|key)(\?|#|$)/i.test(rawUrl)) {
      const buf = Buffer.from(await response.arrayBuffer());
      if (buf.subarray(0, 64).toString('utf8').trimStart().startsWith('#EXTM3U')) {
        isPlaylist = true;
        playlistBody = buf.toString('utf8');
      } else {
        res.setHeader('Content-Type', ct || 'video/mp4');
        res.setHeader('Content-Length', String(buf.length));
        return res.status(response.status === 206 ? 206 : 200).end(buf);
      }
    }

    if (isPlaylist) {
      res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
      res.setHeader('Cache-Control', 'no-store');
      let parentParams: URLSearchParams | null = null;
      try {
        parentParams = new URL(rawUrl).searchParams;
      } catch {}
      const toProxiedUri = (target: string) => {
        const resolved = new URL(target, rawUrl);
        parentParams?.forEach((val, key) => {
          if (!resolved.searchParams.has(key)) resolved.searchParams.set(key, val);
        });
        if (!validateOutboundHttpUrl(resolved.toString())) return '';
        const batchParam = batchIdForStream ? `&batch_id=${encodeURIComponent(batchIdForStream)}` : '';
        return `/video?session_id=${encodeURIComponent(session.sessionId)}${batchParam}&url=${encodeURIComponent(resolved.toString())}`;
      };
      const rewritten = playlistBody
        .split(/\r?\n/)
        .map((line) => {
          const trimmed = line.trim();
          if (!trimmed) return line;
          if (trimmed.startsWith('#')) return line.replace(/URI="([^"]+)"/gi, (_m, uri) => `URI="${toProxiedUri(uri)}"`);
          return toProxiedUri(trimmed);
        })
        .join('\n');
      return res.send(rewritten);
    }

    const contentRange = response.headers.get('content-range');
    const contentLength = response.headers.get('content-length');
    res.setHeader('Content-Type', ct || 'video/mp2t');
    res.setHeader('Accept-Ranges', response.headers.get('accept-ranges') || 'bytes');
    if (contentLength) res.setHeader('Content-Length', contentLength);
    if (contentRange) res.setHeader('Content-Range', contentRange);
    res.status(response.status === 206 || contentRange ? 206 : 200);
    if (!response.body) return res.end();

    const nodeStream = Readable.fromWeb(response.body as WebReadableStream);
    res.once('close', () => {
      if (!nodeStream.destroyed) nodeStream.destroy();
    });
    nodeStream.pipe(res);
  } catch (err: unknown) {
    if (clientAbort.signal.aborted) return;
    if (!res.headersSent) res.status(502).send((err as Error).message || 'Stream proxy failure');
  } finally {
    res.off('close', onResClose);
  }
});

app.get('/api/img_proxy', async (req: Request, res: Response) => {
  const rawUrl = String(req.query.url || '').trim();
  const parsed = validateOutboundHttpUrl(rawUrl);
  if (!parsed) return res.status(400).send('Blocked or invalid url');
  try {
    const response = await fetchWithTimeout(parsed.toString(), { headers: { Accept: 'image/*,*/*;q=0.8' } }, 10000);
    if (!response.ok) return res.status(response.status).send('Image fetch failed');
    const ct = response.headers.get('content-type') || 'image/jpeg';
    if (!ct.startsWith('image/')) return res.status(404).send('Not an image');
    res.setHeader('Content-Type', ct);
    res.setHeader('Cache-Control', 'public, max-age=86400');
    return res.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    return res.status(502).send('Image proxy failure');
  }
});

app.get('/healthz', (_req: Request, res: Response) => {
  res.status(200).json({ ok: true });
});

async function startServer() {
  const isDev = !isProd;
  if (isDev) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({ server: { middlewareMode: true }, appType: 'spa' });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    const distIndexPath = path.join(distPath, 'index.html');
    if (!fs.existsSync(distIndexPath)) {
      console.error(`Production build missing at ${distIndexPath}. Run "npm run build" before starting.`);
    }
    app.use(
      express.static(distPath, {
        index: 'index.html',
        maxAge: '1h',
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('index.html')) {
            res.setHeader('Cache-Control', 'no-cache');
          }
        }
      })
    );
    app.use('/api', (_req: Request, res: Response) => {
      res.status(404).json({ error: 'API route not found' });
    });
    app.get('*', (_req: Request, res: Response) => {
      if (!fs.existsSync(distIndexPath)) {
        return res.status(503).send('Production build not found. Run "npm run build" first.');
      }
      return res.sendFile(distIndexPath);
    });
  }

  const server = app.listen(PORT, HOST, () => {
    console.log(
      `L2R STUDY server running in ${isProd ? 'production' : 'development'} mode at http://${HOST}:${PORT} (Vidyagram: ${VIDYAGRAM_SITE_URL} -> ${VIDYAGRAM_API_BASE})`
    );
  });

  const shutdown = (signal: string) => {
    console.log(`Received ${signal}, shutting down gracefully...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
