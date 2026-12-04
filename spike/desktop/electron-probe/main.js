// BONY-3613 spike: Electron under each OS's network isolation (App Sandbox, network namespace,
// Windows Firewall). Loads a page bundled with the app and prints EPROBE lines: whether it rendered,
// whether the page and the main process reach the network, and the pids of every Electron process
// so the runner can check each one is isolated. EPROBE_OUT also appends them to a file (Windows).
const { app, BrowserWindow } = require('electron');
const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const say = (m) => {
  process.stdout.write(`EPROBE ${m}\n`);
  if (process.env.EPROBE_OUT) fs.appendFileSync(process.env.EPROBE_OUT, `EPROBE ${m}\n`);
};

// Refuse debugger and remote-debugging switches before Chromium acts on them. There is no fuse for
// --remote-debugging-port/pipe (Chromium switches), and the inspect fuse only covers the Node flags.
// EPROBE_ALLOW_DEBUG exists for the spike's control run only, to show what the guard stops.
const debugSwitch = process.argv.find((a) => /^--(inspect|remote-debugging|js-flags)/.test(a));
if (debugSwitch && process.env.EPROBE_ALLOW_DEBUG !== '1') {
  say(`refused: debug switch ${debugSwitch}`);
  process.exit(3);
}

// A fresh profile per run: no HTTP cache or state carried over from an earlier (unisolated) run.
app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'eprobe-')));

function tcpProbe() {
  return new Promise((resolve) => {
    const s = net.connect({ host: '1.1.1.1', port: 443 });
    const t = setTimeout(() => { s.destroy(); resolve('timeout'); }, 5000);
    s.on('connect', () => { clearTimeout(t); s.destroy(); resolve('CONNECTED'); });
    s.on('error', (e) => { clearTimeout(t); resolve(`blocked (${e.code})`); });
  });
}

const result = { loaded: 'NOT-LOADED', fetch: 'none', sidecar: 'none' };
let finished = false;
let sidecar = null;

// The Go sidecar (eprobe-sidecar) sits next to the Electron executable when the runner provides it,
// the way the recovery code would ship. Its answer says whether it inherited the isolation.
function startSidecar() {
  const exe = path.join(path.dirname(process.execPath), process.platform === 'win32' ? 'eprobe-sidecar.exe' : 'eprobe-sidecar');
  if (!fs.existsSync(exe)) return Promise.resolve('none');
  return new Promise((resolve) => {
    sidecar = spawn(exe, [], { stdio: ['pipe', 'pipe', 'inherit'] });
    const t = setTimeout(() => resolve('no answer in 15s'), 15000);
    sidecar.on('error', (e) => { clearTimeout(t); resolve(`spawn failed: ${e.message}`); });
    sidecar.on('exit', (code, sig) => say(`sidecar exited: code=${code} signal=${sig}`));
    sidecar.stdout.once('data', (d) => { clearTimeout(t); resolve(d.toString().trim()); });
    sidecar.stdin.write('ping\n');
  });
}

function finish(why) {
  if (finished) return;
  finished = true;
  say(`finish: ${why}`);
  const pids = app.getAppMetrics().map((m) => `${m.pid}:${m.type}`);
  if (sidecar && sidecar.pid && sidecar.exitCode === null) pids.push(`${sidecar.pid}:Sidecar`);
  say(`PIDS ${pids.join(' ')}`);
  let sidecarTcp = result.sidecar;
  try { sidecarTcp = JSON.parse(result.sidecar).tcp; } catch { /* not JSON: none or an error */ }
  say(`RESULT loaded=${result.loaded} fetch=${result.fetch} sidecar=${String(sidecarTcp).replace(/ /g, '_')}`);
  // Stay up a few seconds so the runner can check the pids above.
  setTimeout(() => {
    if (sidecar) sidecar.stdin.end();
    app.quit();
  }, 8000);
}

app.on('child-process-gone', (e, d) => say(`child process gone: ${d.type} ${d.reason} exit=${d.exitCode}`));

app.whenReady().then(async () => {
  say(`main tcp 1.1.1.1:443: ${await tcpProbe()}`);
  result.sidecar = await startSidecar();
  say(`sidecar: ${result.sidecar}`);
  const win = new BrowserWindow({
    width: 480,
    height: 320,
    webPreferences: { sandbox: true, contextIsolation: true },
  });
  // Electron 33+ passes one event object; older versions pass (event, level, message).
  win.webContents.on('console-message', (e, level, message) => {
    const m = typeof e?.message === 'string' ? e.message : message;
    say(`page: ${m}`);
    if (m === 'loaded') result.loaded = 'loaded';
    if (m.startsWith('fetch')) { result.fetch = m.replace(/ /g, '_'); finish('page reported'); }
  });
  win.webContents.on('render-process-gone', (e, d) => say(`renderer gone: ${d.reason} exit=${d.exitCode}`));
  win.webContents.on('did-fail-load', (e, code, desc, url) => say(`load failed: ${code} ${desc} ${url}`));
  win.loadFile(path.join(__dirname, 'index.html'));
  setTimeout(() => finish('timed out after 40s'), 40000);
});
