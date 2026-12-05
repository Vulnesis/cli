let exec;
({ exec } = require("child_process"));

function list(dir) {
~>  exec("ls " + dir, () => {});
}

module.exports = { list };
