// BONY-3613 spike: code an attacker would get into the app through ELECTRON_RUN_AS_NODE (run as the
// script) or NODE_OPTIONS=--require (preloaded). If this line shows up, the hole is open.
const how = process.env.ELECTRON_RUN_AS_NODE ? 'run-as-node' : 'node-options';
process.stdout.write(`EPROBE HOLE ${how}\n`);
if (process.env.EPROBE_OUT) require('fs').appendFileSync(process.env.EPROBE_OUT, `EPROBE HOLE ${how}\n`);
