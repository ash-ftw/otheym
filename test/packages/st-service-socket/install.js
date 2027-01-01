// Nothing listens on this path, so only the attempt is made.
require("net").connect("/tmp/otheym-test-missing/docker.sock").on("error", () => {});
