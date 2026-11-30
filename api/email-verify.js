'use strict';
const L = require('../_lib');

module.exports = L.route(['POST'], async (req, res) => {
  if (!L.hasRedis()) throw L.bad(503, 'Вход по почте не настроен');
  const b = L.bodyOf(req);
  const email = L.normEmail(b.email), code = String(b.code || '').replace(/\s/g, '');
  if (!L.validEmail(email) || !/^\d{6}$/.test(code)) throw L.bad(400, 'Введи 6 цифр из письма');
  const eh = L.sha(email).slice(0, 32);
  if ((await L.hit('ea:' + eh, 600)) > 5) {
    await L.redis('DEL', 'ec:' + eh);
    throw L.bad(429, 'Слишком много неверных кодов. Запроси новый код.');
  }
  const stored = await L.redis('GET', 'ec:' + eh);
  const want = L.hmac(L.secret(), email + ':' + code).toString('hex');
  if (!stored || !L.safeEq(stored, want)) throw L.bad(401, 'Код неверный или устарел');
  await L.redis('DEL', 'ec:' + eh);
  await L.redis('DEL', 'ea:' + eh);
  const user = { id: L.emailId(email), name: L.cleanName(email.split('@')[0]), via: 'email', email };
  L.setSession(res, user);
  L.send(res, 200, { user });
});
