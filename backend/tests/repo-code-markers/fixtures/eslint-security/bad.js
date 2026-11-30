const cp = require("child_process");
module.exports.run = (x) => cp.exec("ls " + x);
module.exports.ev = (s) => eval(s);
const re = new RegExp(process.argv[2]);
module.exports.re = re;
