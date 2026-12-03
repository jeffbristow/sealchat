// Seal Chat 1.13.0 UI test: using your own post-quantum subkey, in the real app window.
// Sets up Seal Chat with a known key (so this test can make a matching "other program"
// export with its own subkey), lets main.js add Seal Chat's subkey, then in Settings → You:
// imports the user's subkey through the dialog (asked for the file's passphrase), sees it
// marked "your own", then goes back to a subkey made by Seal Chat. No Tor needed.
//   npm run test:pq-import-ui     (screenshots: node test/pq-import-ui-test.mjs <folder>)
import { spawn } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = process.argv[2] || null;
const openpgp = require('openpgp');
const pqc = require('../src/main/pqc');
const { Identity } = require('../src/main/identity');

// the user's key, and their own export of it with a post-quantum subkey made "elsewhere"
const P = 'seal-chat-pass-123', Q = 'own-subkey-pass-456';
const base = await Identity.generate({ name: 'Own Subkey Test', passphrase: P });
const k = await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: base }), passphrase: P });
const ownExport = await pqc.addSubkey(base, k, Q, new Date());

const data = tmpdir() + '/sealchat-pqimport-' + Date.now();
mkdirSync(data, { recursive: true });
const electron = require('electron');
const proc = spawn(electron, [root, '--remote-debugging-port=19344'], { env: { ...process.env, SEALCHAT_DATA_DIR: data }, stdio: 'ignore' });
const wait = ms => new Promise(r => setTimeout(r, ms));
const kill = () => { try { proc.kill(); } catch {} };
setTimeout(() => { console.log('TIMEOUT'); kill(); process.exit(2); }, 240000);
let fails = 0;
const ok = (n, c, x = '') => { if (!c) { fails++; console.log('FAIL', n, x); } else console.log('  ok', n); };

let ws;
for (let i = 0; i < 80 && !ws; i++) { try { const t = await (await fetch('http://127.0.0.1:19344/json')).json(); const p = t.find(x => x.type === 'page' && /index\.html/.test(x.url)); if (p) ws = new WebSocket(p.webSocketDebuggerUrl); } catch {} await wait(500); }
if (!ws) { console.log('no window'); kill(); process.exit(1); }
if (ws.readyState !== 1) await new Promise(r => ws.addEventListener('open', r));
let id = 0; const pending = new Map(); const errors = [];
ws.addEventListener('message', e => { const m = JSON.parse(e.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text); });
const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const js = async expr => { const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); return r.result.result ? r.result.result.value : undefined; };
const shot = async name => { const s = await send('Page.captureScreenshot', { format: 'png' }); out && writeFileSync(out + '/' + name + '.png', Buffer.from(s.result.data, 'base64')); };
const until = async (expr, ms) => { const end = Date.now() + ms; while (Date.now() < end) { if (await js(expr)) return true; await wait(500); } return false; };
const sPq = () => js(`document.getElementById('sPq').textContent`);
await send('Runtime.enable'); await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 800, deviceScaleFactor: 1, mobile: false });
await wait(3000);

// set up with the known key → main.js adds Seal Chat's own subkey
const setupR = await js(`call('setup:importKey', { armored: ${JSON.stringify(base)}, passphrase: ${JSON.stringify(P)}, remember: true, displayName: 'Own Subkey Test' }).then(() => 'ok', e => 'error: ' + e.message)`);
ok('set up with the known key', setupR === 'ok', setupR);
await until(`call('setup:state').then(s => s.stage === 'ready')`, 30000);
await js(`route().then(() => true)`); await wait(500);
ok('main screen', await until(`!document.getElementById('mainScreen').classList.contains('hidden')`, 20000));
ok("Seal Chat's subkey was added", await until(`call('me:get').then(m => m.pq && m.pqInfo.subkeys.length === 1)`, 30000));
const first = await js(`call('me:get').then(m => m.pqInfo.subkeys[0].fp)`);
await js(`openSettings(); true`);
ok('Settings: "made by Seal Chat" + both buttons', await until(`/made by Seal Chat/.test(document.getElementById('sPq').textContent) && !!document.querySelector('#sPq [data-pq=import]') && /Make a new subkey/.test(document.querySelector('#sPq [data-pq=renew]').textContent)`, 10000), await sPq());
await js(`document.getElementById('sPq').scrollIntoView({ block: 'center' }); true`); await wait(300); await shot('own-1-settings');

// import through the dialog: pasted text, then asked for the file's passphrase
await js(`document.querySelector('#sPq [data-pq=import]').click(); true`); await wait(400);
ok('dialog open, names your fingerprint', await js(`!document.getElementById('modal').classList.contains('hidden') && /your own post-quantum subkey/i.test(document.getElementById('mTitle').textContent) && /fingerprint ending [0-9A-F]{4} [0-9A-F]{4},/.test(document.getElementById('mBody').textContent)`), await js(`document.getElementById('mBody').textContent.slice(0, 300)`));
await js(`document.getElementById('pqText').value = ${JSON.stringify(ownExport)}; document.getElementById('pqText').dispatchEvent(new Event('input')); true`);
await shot('own-2-dialog');
await js(`document.getElementById('mOk').click(); true`);
ok('asks for the passphrase of the file', await until(`!document.getElementById('pqPassRow').classList.contains('hidden') && /different passphrase/.test(document.getElementById('mErr').textContent)`, 20000), await js(`document.getElementById('mErr').textContent`));
await js(`document.getElementById('pqPass').value = 'not it'; document.getElementById('mOk').click(); true`);
ok('a wrong one is refused', await until(`/doesn't open/.test(document.getElementById('mErr').textContent)`, 20000), await js(`document.getElementById('mErr').textContent`));
await shot('own-3-passphrase');
await js(`document.getElementById('pqPass').value = ${JSON.stringify(Q)}; document.getElementById('mOk').click(); true`);
ok('dialog closes', await until(`document.getElementById('modal').classList.contains('hidden')`, 30000), await js(`document.getElementById('mErr').textContent`));
ok('Settings: "your own (imported)", 1 older subkey retired', await until(`/your own.*\\(imported\\)/.test(document.getElementById('sPq').textContent) && /1 older subkey retired/.test(document.getElementById('sPq').textContent)`, 15000), await sPq());
ok('button now offers to go back', await js(`/Go back to a Seal Chat subkey/.test(document.querySelector('#sPq [data-pq=renew]').textContent)`));
const m1 = await js(`call('me:get').then(m => ({ n: m.pqInfo.subkeys.length, fp: m.pqInfo.subkeys[0].fp, imported: m.pqInfo.subkeys[0].imported, pq: m.pq }))`);
ok('one active subkey, not the first one, marked imported', m1.n === 1 && m1.fp !== first && m1.imported && m1.pq, JSON.stringify(m1));
await js(`document.getElementById('sPq').scrollIntoView({ block: 'center' }); true`); await wait(300); await shot('own-4-imported');

// back to a subkey made by Seal Chat
await js(`document.querySelector('#sPq [data-pq=renew]').click(); true`); await wait(400);
ok('go-back dialog', await js(`/Go back to a subkey made by Seal Chat/.test(document.getElementById('mTitle').textContent)`));
await js(`document.getElementById('mOk').click(); true`);
ok('Settings: "made by Seal Chat" again, 2 older subkeys retired', await until(`/made by Seal Chat/.test(document.getElementById('sPq').textContent) && /2 older subkeys retired/.test(document.getElementById('sPq').textContent)`, 20000), await sPq());
const m2 = await js(`call('me:get').then(m => ({ n: m.pqInfo.subkeys.length, fp: m.pqInfo.subkeys[0].fp, imported: m.pqInfo.subkeys[0].imported }))`);
ok('a third, new subkey is the active one', m2.n === 1 && m2.fp !== first && m2.fp !== m1.fp && !m2.imported, JSON.stringify(m2));
await wait(300); await shot('own-5-back');

// the window drawn again from scratch: same state
await js(`route().then(() => true)`); await wait(500);
ok('redrawn: still the new subkey, 2 retired', await until(`call('me:get').then(m => m.pqInfo.subkeys.length === 1 && m.pqInfo.subkeys[0].fp === ${JSON.stringify(m2.fp)} && m.pqInfo.retired === 2)`, 20000));

ok('no script errors', errors.length === 0, errors.join(' | '));
console.log(fails ? fails + ' FAILED' : 'all own-subkey UI checks passed');
ws.close(); kill(); process.exit(fails ? 1 : 0);
