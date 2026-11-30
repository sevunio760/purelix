'use strict';
const crypto = require('crypto');

const COOKIE = 'apex_s';
const SESSION_DAYS = 30;

function secret() {
  const s = process.env.SESSION_SECRET;
  if (!s || s.length < 24) throw Object.assign(new Error('SESSION_SECRET is not set (min 24 chars)'), { status: 500, public: 'Сервер не настроен' });
  return s;
}
const b64u = (x) => Buffer.from(x).toString('base64url');
const sha = (x) => crypto.createHash('sha256').update(x).digest('hex');
const hmac = (key, x) => crypto.createHmac('sha256', key).update(x).digest();
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/* ---- session token (HS256 JWT) ---- */
function signToken(payload, ttlSec) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify({ ...payload, iat: now, exp: now + ttlSec }));
  const s = hmac(secret(), h + '.' + p).toString('base64url');
  return h + '.' + p + '.' + s;
}
function verifyToken(tok) {
  if (typeof tok !== 'string') return null;
  const a = tok.split('.');
  if (a.length !== 3) return null;
  const good = hmac(secret(), a[0] + '.' + a[1]).toString('base64url');
  if (!safeEq(a[2], good)) return null;
  let p;
  try { p = JSON.parse(Buffer.from(a[1], 'base64url').toString()); } catch (e) { return null; }
  if (!p || typeof p.exp !== 'number' || p.exp < Date.now() / 1000) return null;
  return p;
}

/* ---- cookies ---- */
function readCookie(req, name) {
  const c = req.headers && req.headers.cookie;
  if (!c) return null;
  for (const part of c.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
function setSession(res, user) {
  const tok = signToken({ sub: user.id, nm: user.name, via: user.via, em: user.email || null }, SESSION_DAYS * 86400);
  const secure = process.env.VERCEL || process.env.FORCE_SECURE_COOKIE ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${COOKIE}=${tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}${secure}`);
}
function clearSession(res) {
  const secure = process.env.VERCEL || process.env.FORCE_SECURE_COOKIE ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);
}
function getUser(req) {
  const p = verifyToken(readCookie(req, COOKIE));
  return p ? { id: p.sub, name: p.nm, via: p.via, email: p.em || null } : null;
}

/* ---- http helpers ---- */
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}
function bodyOf(req) {
  const b = req.body;
  if (b && typeof b === 'object' && !Buffer.isBuffer(b)) return b;
  if (typeof b === 'string' || Buffer.isBuffer(b)) { try { return JSON.parse(String(b)); } catch (e) { return {}; } }
  return {};
}
function originOk(req) {
  const o = req.headers.origin;
  if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}
/* wrap a handler: method check, same-origin check for writes, uniform errors */
function route(methods, fn) {
  return async (req, res) => {
    try {
      if (!methods.includes(req.method)) { res.setHeader('Allow', methods.join(', ')); return send(res, 405, { error: 'method' }); }
      if (req.method !== 'GET' && !originOk(req)) return send(res, 403, { error: 'origin' });
      await fn(req, res);
    } catch (e) {
      const st = e.status || 500;
      if (st >= 500) console.error('[api]', req.url, e && e.message);
      send(res, st, { error: e.public || (st >= 500 ? 'Ошибка сервера' : 'Ошибка запроса') });
    }
  };
}
const bad = (status, msg) => Object.assign(new Error(msg), { status, public: msg });
function clientIp(req) {
  const f = req.headers['x-forwarded-for'];
  return (f ? String(f).split(',')[0] : (req.socket && req.socket.remoteAddress) || 'x').trim();
}

/* ---- user data ---- */
function cleanName(s, fallback) {
  const t = String(s || '').replace(/[\u0000-\u001f\u007f<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, 24);
  return t || fallback || 'Гонщик';
}
const normEmail = (e) => String(e || '').trim().toLowerCase();
const EMAIL_RE = /^[^\s@<>()\[\]\\,;:"]{1,64}@[^\s@<>()\[\]\\,;:"]{1,255}\.[a-z]{2,}$/i;
const validEmail = (e) => e.length <= 254 && EMAIL_RE.test(e);
/* Google and e-mail logins share one account per verified address */
const emailId = (email) => 'e:' + sha(normEmail(email)).slice(0, 32);

/* ---- Redis over REST (Upstash / Vercel Marketplace) ---- */
const rUrl = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const rTok = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const hasRedis = () => !!(rUrl() && rTok());
async function redis(...cmd) {
  if (!hasRedis()) throw Object.assign(new Error('redis not configured'), { status: 503, public: 'Хранилище не подключено' });
  const r = await fetch(rUrl(), {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + rTok(), 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error('redis: ' + (j.error || r.status));
  return j.result;
}
/* fixed-window counter: returns the new count */
async function hit(key, windowSec) {
  const n = await redis('INCR', key);
  if (n === 1) await redis('EXPIRE', key, String(windowSec));
  return n;
}

module.exports = {
  COOKIE, secret, sha, hmac, safeEq, signToken, verifyToken, readCookie, setSession, clearSession, getUser,
  send, bodyOf, route, bad, clientIp, cleanName, normEmail, validEmail, emailId, hasRedis, redis, hit,
};
