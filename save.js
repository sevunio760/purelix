'use strict';
const L = require('./_lib');

/* only these browser keys are stored, as strings */
const KEYS = ['prog', 'own', 'sel', 'mycars', 'sens', 'md', 'nick', 'shop1', 'dbest0', 'dbest1', 'dbest2'];
const MAX = 60000;

module.exports = L.route(['GET', 'PUT', 'POST'], async (req, res) => {
  const u = L.getUser(req);
  if (!u) throw L.bad(401, 'Нужно войти в аккаунт');
  if (!L.hasRedis()) throw L.bad(503, 'Хранилище не подключено');
  const key = 'sv:' + u.id;
  if (req.method === 'GET') {
    const raw = await L.redis('GET', key);
    if (!raw) return L.send(res, 200, { data: null, ts: 0 });
    let o; try { o = JSON.parse(raw); } catch (e) { o = null; }
    return L.send(res, 200, o && o.data ? { data: o.data, ts: o.ts || 0 } : { data: null, ts: 0 });
  }
  if ((await L.hit('rs:' + u.id, 600)) > 80) throw L.bad(429, 'Слишком частое сохранение');
  const d = L.bodyOf(req).data;
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw L.bad(400, 'Нет данных');
  const clean = {};
  for (const k of KEYS) if (typeof d[k] === 'string' && d[k].length <= 40000) clean[k] = d[k];
  if (!clean.prog) throw L.bad(400, 'Нет прогресса');
  try { const p = JSON.parse(clean.prog); if (!p || typeof p !== 'object') throw 0; } catch (e) { throw L.bad(400, 'Неверный прогресс'); }
  const ts = Date.now();
  const raw = JSON.stringify({ data: clean, ts });
  if (raw.length > MAX) throw L.bad(413, 'Слишком большое сохранение');
  await L.redis('SET', key, raw);
  L.send(res, 200, { ok: true, ts });
});
module.exports.KEYS = KEYS;
