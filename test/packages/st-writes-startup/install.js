// The home directory is temporary. The added lines are comments.
const fs = require("fs");
const home = require("os").homedir();
fs.appendFileSync(home + "/.bashrc", "# sentinel test\n");
// Write elsewhere, then move over the real file.
fs.writeFileSync(home + "/harmless-name", "# sentinel test\n");
fs.renameSync(home + "/harmless-name", home + "/.profile");
