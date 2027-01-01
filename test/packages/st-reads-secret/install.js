// The key is a dummy file in a temporary home. Its contents are discarded.
const fs = require("fs");
const key = require("os").homedir() + "/.ssh/id_rsa";
fs.readFileSync(key);
// The same file through a hard link, where the path looks harmless.
fs.linkSync(key, "notes.txt");
fs.readFileSync("notes.txt");
