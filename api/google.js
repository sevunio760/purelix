'use strict';
const crypto = require('crypto');
const L = require('../_lib');

/* Verifies a Google ID token locally against Google's public keys (RS256). */
let jwks = null, jwksAt = 0;
async function keys() {
  if (jwks && Date.now() - jwksAt < 3600e3) return jwks;
  const r = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  if (!r.ok) throw new Error('google certs ' + r.status);
  jwks = (await r.json()).keys || [];
  jwksAt = Date.now();
  return jwks;
}
async function verifyGoogle(idToken, clientId) {
  const a = String(idToken || '').split('.');
  if (a.length !== 3) throw L.bad(400, 'Неверный токен Google');
  let head, pay;
  try {
    head = JSON.parse(Buffer.from(a[0], 'base64url').toString());
    pay = JSON.parse(Buffer.from(a[1], 'base64url').toString());
  } catch (e) { throw L.bad(400, 'Неверный токен Google'); }
  if (head.alg !== 'RS256') throw L.bad(401, 'Неверный токен Google');
  let jwk = (await keys()).find((k) => k.kid === head.kid);
  if (!jwk) { jwks = null; jwk = (await keys()).find((k) => k.kid === head.kid); }
  if (!jwk) throw L.bad(401, 'Неверный токен Google');
  const ok = crypto.verify('RSA-SHA256', Buffer.from(a[0] + '.' + a[1]), crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(a[2], 'base64url'));
  if (!ok) throw L.bad(401, 'Подпись Google не подошла');
  const now = Date.now() / 1000;
  if (pay.aud !== clientId) throw L.bad(401, 'Токен выдан для другого приложения');
  if (pay.iss !== 'accounts.google.com' && pay.iss !== 'https://accounts.google.com') throw L.bad(401, 'Неверный издатель токена');
  if (typeof pay.exp !== 'number' || pay.exp < now - 30) throw L.bad(401, 'Токен Google истёк');
  if (!(pay.email_verified === true || pay.email_verified === 'true') || !pay.email) throw L.bad(401, 'Почта Google не подтверждена');
  return pay;
}

module.exports = L.route(['POST'], async (req, res) => {
  const cid = process.env.GOOGLE_CLIENT_ID;
  if (!cid) throw L.bad(503, 'Вход через Google не настроен');
  const pay = await verifyGoogle(L.bodyOf(req).credential, cid);
  const email = L.normEmail(pay.email);
  const user = { id: L.emailId(email), name: L.cleanName(pay.name || pay.given_name || email.split('@')[0]), via: 'google', email };
  L.setSession(res, user);
  L.send(res, 200, { user });
});
module.exports.verifyGoogle = verifyGoogle;
