'use strict';
const L = require('./_lib');
module.exports = L.route(['GET'], async (req, res) => {
  const tg = !!(process.env.TELEGRAM_BOT_TOKEN && process.env.TELEGRAM_BOT_USERNAME);
  L.send(res, 200, {
    ok: true,
    google: process.env.GOOGLE_CLIENT_ID || null,
    telegram: tg ? process.env.TELEGRAM_BOT_USERNAME.replace(/^@/, '') : null,
    email: !!(process.env.RESEND_API_KEY && process.env.MAIL_FROM && L.hasRedis()),
    save: L.hasRedis(),
  });
});
