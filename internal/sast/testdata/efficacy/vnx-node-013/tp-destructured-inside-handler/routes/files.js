const express = require('express');

const router = express.Router();

router.get('/ls', (req, res) => {
  const { exec } = require('child_process');
~>  exec('ls ' + req.query.d, (err, out) => res.send(out));
});

router.get('/du', function (req, res) {
  var { execSync: sh } = require('child_process');
~>  res.send(sh(`du -sh ${req.query.dir}`));
});

module.exports = router;
