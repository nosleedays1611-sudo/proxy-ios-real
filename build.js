"use strict";
const fs = require("node:fs");
fs.rmSync("dist", { recursive: true, force: true });
fs.mkdirSync("dist", { recursive: true });
fs.writeFileSync("dist/boot.js", '"use strict";\nrequire("../server.js");\n');
console.log("Entrada de produção criada em dist/boot.js");
