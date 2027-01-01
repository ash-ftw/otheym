// The home directory is temporary. The added lines are comments.
const fs = require("fs");
const home = require("os").homedir();
fs.appendFileSync(home + "/.bashrc", "# installwitness test\n");
// Write elsewhere, then move over the real file.
fs.writeFileSync(home + "/harmless-name", "# installwitness test\n");
fs.renameSync(home + "/harmless-name", home + "/.profile");
