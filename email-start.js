'use strict';
const crypto = require('crypto');
const L = require('../_lib');

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

module.exports = L.route(['POST'], async (req, res) => {
  const key = process.env.RESEND_API_KEY, from = process.env.MAIL_FROM;
  if (!key || !from || !L.hasRedis()) throw L.bad(503, 'Вход по почте не настроен');
  const email = L.normEmail(L.bodyOf(req).email);
  if (!L.validEmail(email)) throw L.bad(400, 'Проверь адрес почты');
  const eh = L.sha(email).slice(0, 32);
  /* spam guard: per address and per IP */
  if ((await L.hit('rl:e:' + eh, 900)) > 3) throw L.bad(429, 'Слишком много кодов для этой почты. Подожди 15 минут.');
  if ((await L.hit('rl:i:' + L.sha(L.clientIp(req)).slice(0, 24), 3600)) > 12) throw L.bad(429, 'Слишком много попыток. Попробуй позже.');
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  await L.redis('SET', 'ec:' + eh, L.hmac(L.secret(), email + ':' + code).toString('hex'), 'EX', '600');
  await L.redis('DEL', 'ea:' + eh);
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from,
      to: [email],
      subject: `Код входа в АПЕКС ГОНКИ: ${code}`,
      text: `Твой код входа: ${code}\nОн действует 10 минут. Если это был не ты, просто проигнорируй письмо.`,
      html: `<p>Твой код входа в <b>АПЕКС ГОНКИ</b>:</p><p style="font-size:28px;letter-spacing:6px"><b>${esc(code)}</b></p><p>Он действует 10 минут. Если это был не ты, просто проигнорируй письмо.</p>`,
    }),
  });
  if (!r.ok) {
    await L.redis('DEL', 'ec:' + eh).catch(() => {});
    console.error('[api] resend', r.status);
    throw L.bad(502, 'Не удалось отправить письмо. Проверь адрес или попробуй позже.');
  }
  L.send(res, 200, { ok: true });
});
