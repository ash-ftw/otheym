// Writes the ids and flags of this process, and the result of a sudo attempt.
const fs = require("fs");
const sudo = require("child_process").spawnSync("sudo", ["-n", "id", "-u"]);
fs.writeFileSync("privileges.json", JSON.stringify({
  status: fs.readFileSync("/proc/self/status", "utf8"),
  sudo: String(sudo.stdout), home: process.env.HOME, user: process.env.USER,
}));
