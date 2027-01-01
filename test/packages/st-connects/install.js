// INSTALLWITNESS_TEST_PORT is a server on this machine, started by the test.
const port = Number(process.env.INSTALLWITNESS_TEST_PORT);
require("net").connect(port, "127.0.0.1").on("error", () => {}).on("connect", function () { this.destroy(); });
const udp = require("dgram").createSocket("udp6");
udp.on("error", () => udp.close());
udp.send("hello", port, "::1", () => udp.close());
