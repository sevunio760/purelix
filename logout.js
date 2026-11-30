'use strict';
const L = require('./_lib');
module.exports = L.route(['POST'], async (req, res) => {
  L.clearSession(res);
  L.send(res, 200, { ok: true });
});
