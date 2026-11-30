'use strict';
const L = require('./_lib');
module.exports = L.route(['GET'], async (req, res) => {
  L.send(res, 200, { user: L.getUser(req) });
});
