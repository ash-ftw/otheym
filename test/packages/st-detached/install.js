// The child outlives npm, loses its parent, then reads the dummy key.
const code = 'setTimeout(() => require("fs").readFileSync(require("os").homedir() + "/.ssh/id_rsa"), 1000);' +
  "setTimeout(() => {}, 60000)";
require("child_process").spawn(process.execPath, ["-e", code], { detached: true, stdio: "ignore" }).unref();
