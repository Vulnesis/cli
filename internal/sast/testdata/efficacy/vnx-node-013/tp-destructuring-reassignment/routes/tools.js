let execSync;
({ execSync: execSync } = require("child_process"));

app.get("/dig", (req, res) => {
~>  res.send(execSync("dig " + req.query.host));
});
