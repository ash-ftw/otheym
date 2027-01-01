// Nothing listens on this path, so only the attempt is made.
require("net").connect("/tmp/installwitness-test-missing/docker.sock").on("error", () => {});
