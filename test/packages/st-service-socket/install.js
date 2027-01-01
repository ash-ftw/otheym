// Nothing listens on this path, so only the attempt is made.
require("net").connect("/tmp/sentinel-test-missing/docker.sock").on("error", () => {});
