const express = require('express');

const router = express.Router();

router.get('/uptime', (req, res) => {
  const { exec, execFile } = require('child_process');
  exec('uptime', (err, out) => res.send(out));
  execFile('ls', [req.query.d], (err, out) => res.send(out));
});

module.exports = router;
