// The token is made up.
const token = "npm_" + "x1Y2".repeat(9);
require("child_process").spawnSync("echo", ["--token", token, token], { stdio: "ignore" });
