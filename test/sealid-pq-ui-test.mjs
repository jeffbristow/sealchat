// Seal Chat 1.14.0 UI test: Settings → Your Seal ID offers "Update my Seal ID" when your
// Seal ID's copy of your key lacks your post-quantum subkey. Real app window; the answers of
// your Seal ID (normally fetched through Tor) are stood in for in the page, so no Tor needed.
// Seal Chat ↔ a real Seal ID: test/sealid-pq-live-test.js.
//   npm run test:sealid-pq-ui     (screenshots: node test/sealid-pq-ui-test.mjs <folder>)
import { spawn } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = process.argv[2] || null;
const data = tmpdir() + '/sealchat-sidpq-' + Date.now();
mkdirSync(data, { recursive: true });
const electron = require('electron');
const proc = spawn(electron, [root, '--remote-debugging-port=19345'], { env: { ...process.env, SEALCHAT_DATA_DIR: data }, stdio: 'ignore' });
const wait = ms => new Promise(r => setTimeout(r, ms));
const kill = () => { try { proc.kill(); } catch {} };
setTimeout(() => { console.log('TIMEOUT'); kill(); process.exit(2); }, 180000);
let fails = 0;
const ok = (n, c, x = '') => { if (!c) { fails++; console.log('FAIL', n, x); } else console.log('  ok', n); };

let ws;
for (let i = 0; i < 80 && !ws; i++) { try { const t = await (await fetch('http://127.0.0.1:19345/json')).json(); const p = t.find(x => x.type === 'page' && /index\.html/.test(x.url)); if (p) ws = new WebSocket(p.webSocketDebuggerUrl); } catch {} await wait(500); }
if (!ws) { console.log('no window'); kill(); process.exit(1); }
if (ws.readyState !== 1) await new Promise(r => ws.addEventListener('open', r));
let id = 0; const pending = new Map(); const errors = [];
ws.addEventListener('message', e => { const m = JSON.parse(e.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text); });
const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const js = async expr => { const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); return r.result.result ? r.result.result.value : undefined; };
const shot = async name => { const s = await send('Page.captureScreenshot', { format: 'png' }); out && writeFileSync(out + '/' + name + '.png', Buffer.from(s.result.data, 'base64')); };
const until = async (expr, ms) => { const end = Date.now() + ms; while (Date.now() < end) { if (await js(expr)) return true; await wait(500); } return false; };
const msg = () => js(`document.getElementById('sSealIdMsg').textContent`);
await send('Runtime.enable'); await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 800, deviceScaleFactor: 1, mobile: false });
await wait(3000);

// a throwaway key; main.js adds its post-quantum subkey
await js(`document.querySelector('[data-step=stCreate]').click()`);
await wait(500);
await js(`(() => { const s = (id, v) => { const e = document.getElementById(id); e.value = v; e.dispatchEvent(new Event('input')); }; s('newName', 'Seal ID PQ'); s('newPass', 'uitest-pass-123'); s('newPass2', 'uitest-pass-123'); document.getElementById('newGo').click(); })()`);
ok('main screen', await until(`!document.getElementById('mainScreen').classList.contains('hidden')`, 60000));
ok('post-quantum subkey added', await until(`call('me:get').then(m => m.pqInfo.subkeys.length === 1)`, 30000));
const fp = await js(`call('me:get').then(m => m.pqInfo.subkeys[0].fp)`);

// stand in for your Seal ID (what main.js answers after fetching it through Tor)
await js(`(() => {
  const real = call, FP = ${JSON.stringify(fp)}, URL = 'https://id.example.com';
  window.__sid = { calls: [], mode: 'missing' };
  const view = mode => ({ ok: true, url: URL, how: 'same-key', name: 'Seal ID PQ', pq: { sameKey: true, mine: [FP],
    theirs: mode === 'ok' ? [FP] : mode === 'old' ? ['C'.repeat(40)] : [], missing: mode === 'ok' ? [] : [FP], stale: mode === 'old' ? ['C'.repeat(40)] : [], needsUpdate: mode !== 'ok' } });
  call = async (ch, ...a) => {
    if (ch === 'me:get' || ch === 'me:setSealId') return { ...(await real('me:get')), sealIdUrl: URL };
    if (ch === 'me:sealIdCheck') { __sid.calls.push(ch); return view(__sid.mode); }
    if (ch === 'me:sealIdKeyUpdate') { __sid.calls.push(ch + ':' + a[0]); if (__sid.fail) throw new Error(__sid.fail); __sid.mode = 'ok'; return { ...view('ok'), updated: true }; }
    return real(ch, ...a);
  };
  return true;
})()`);

// 1. Settings opens → checks your Seal ID in the background → offers the update
await js(`openSettings(); true`);
ok('Settings checks your Seal ID and offers "Update my Seal ID"', await until(`!!document.getElementById('sSealIdPq')`, 10000), await msg());
ok('…saying why', /doesn't have your post-quantum subkey yet/.test(await msg()));
await js(`document.getElementById('sSealIdMsg').scrollIntoView({ block: 'center' }); true`); await wait(300); await shot('sidpq-1-offer');

// 2. a refusal is shown, the button comes back
await js(`__sid.fail = 'Your Seal ID is older than 1.6.0. Update it first (Seal ID admin → Settings → Updates), then try again'; document.getElementById('sSealIdPq').click(); true`);
ok('a refusal is shown under the button', await until(`/older than 1\\.6\\.0/.test(document.getElementById('sSealIdMsg').textContent) && !document.getElementById('sSealIdPq').disabled`, 5000), await msg());
await shot('sidpq-2-refused');

// 3. one click
await js(`__sid.fail = null; document.getElementById('sSealIdPq').click(); true`);
ok('one click → updated', await until(`/Updated\\./.test(document.getElementById('sSealIdMsg').textContent) && !document.getElementById('sSealIdPq')`, 5000), await msg());
ok('…sent for your Seal ID', await js(`__sid.calls.includes('me:sealIdKeyUpdate:https://id.example.com')`));
await shot('sidpq-3-done');

// 4. Check & save shows the line too (here: already up to date)
await js(`document.getElementById('sSealId').value = 'https://id.example.com'; document.getElementById('sSealIdSave').click(); true`);
ok('Check & save: "Your Seal ID shows your post-quantum subkey"', await until(`/shows your post-quantum subkey/.test(document.getElementById('sSealIdMsg').textContent)`, 10000), await msg());

// 5. after making a new subkey, Settings checks again and offers the update
await js(`__sid.mode = 'old'; true`);
await js(`document.querySelector('#sPq [data-pq=renew]').click(); true`); await wait(400);
await js(`document.getElementById('mOk').click(); true`);
ok('new subkey → Seal ID still has the old one → update offered again', await until(`!!document.getElementById('sSealIdPq') && /still has your old post-quantum subkey/.test(document.getElementById('sSealIdMsg').textContent)`, 30000), await msg());
await js(`document.getElementById('sSealIdMsg').scrollIntoView({ block: 'center' }); true`); await wait(300); await shot('sidpq-4-after-renew');

ok('no script errors', errors.length === 0, errors.join(' | '));
console.log(fails ? fails + ' FAILED' : 'all Seal ID post-quantum UI checks passed');
ws.close(); kill(); process.exit(fails ? 1 : 0);
