'use strict';

function ping(host) {
  const { execSync } = require('child_process');
~>  return execSync('ping -c 1 ' + host);
}

function lookup(name, cb) {
  let { exec: run } = require("node:child_process");
~>  run(`host ${name}`, cb);
}

~>function p(h){ const {execSync}=require("child_process"); return execSync("ping "+h) }
