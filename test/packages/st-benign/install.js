// Writes only inside its own directory, as a normal build step would.
require("fs").writeFileSync("built.txt", "ok");
