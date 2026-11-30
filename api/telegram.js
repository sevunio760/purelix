'use strict';
const crypto = require('crypto');
const L = require('../_lib');

/* Telegram Login Widget: https://core.telegram.org/widgets/login#checking-authorization */
function checkTelegram(data, botToken, now) {
  const hash = String(data.hash || '');
  if (!/^[0-9a-f]{64}$/.test(hash)) throw L.bad(401, 'Неверные данные Telegram');
  const rest = Object.keys(data).filter((k) => k !== 'hash').sort();
  const str = rest.map((k) => `${k}=${data[k]}`).join('\n');
  const key = crypto.createHash('sha256').update(botToken).digest();
  const good = crypto.createHmac('sha256', key).update(str).digest('hex');
  if (!L.safeEq(hash, good)) throw L.bad(401, 'Подпись Telegram не подошла');
  const t = Number(data.auth_date);
  const n = Math.floor((now || Date.now()) / 1000);
  if (!Number.isFinite(t) || n - t > 86400 || t - n > 300) throw L.bad(401, 'Вход Telegram устарел, попробуй ещё раз');
  return hash;
}

module.exports = L.route(['POST'], async (req, res) => {
  const tok = process.env.TELEGRAM_BOT_TOKEN;
  if (!tok) throw L.bad(503, 'Вход через Telegram не настроен');
  const d = L.bodyOf(req);
  for (const k of Object.keys(d)) if (typeof d[k] !== 'string' && typeof d[k] !== 'number') throw L.bad(400, 'Неверные данные Telegram');
  const hash = checkTelegram(d, tok);
  if (!/^\d{1,20}$/.test(String(d.id))) throw L.bad(400, 'Неверные данные Telegram');
  if (L.hasRedis()) { /* a signed payload may be used once */
    const fresh = await L.redis('SET', 'tg:' + hash, '1', 'NX', 'EX', '90000');
    if (!fresh) throw L.bad(401, 'Эти данные Telegram уже использованы, нажми кнопку ещё раз');
  }
  const nm = L.cleanName([d.first_name, d.last_name].filter(Boolean).join(' ') || d.username, 'Telegram');
  const user = { id: 't:' + String(d.id), name: nm, via: 'telegram', email: null };
  L.setSession(res, user);
  L.send(res, 200, { user });
});
module.exports.checkTelegram = checkTelegram;
