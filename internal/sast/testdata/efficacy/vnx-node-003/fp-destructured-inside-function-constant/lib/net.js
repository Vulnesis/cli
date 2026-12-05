'use strict';

function uptime() {
  const { execSync, execFileSync } = require('child_process');
  execFileSync('ping', ['-c', '1', process.argv[2]]);
  return execSync('uptime');
}

module.exports = { uptime };
