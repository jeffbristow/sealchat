// Seal Chat 1.12.1 UI test: post-quantum encryption in the window — Settings → You (your
// subkey), the 🛡 mark in the contact list, the chat header badge and the box at the top of a
// contact's details. Starts the real app with a throwaway key (so the post-quantum subkey is
// really made, by main.js), no Tor needed.
//   npm run test:pq-ui            (screenshots: node test/pq-ui-test.mjs <folder>)
import { spawn } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = process.argv[2] || null;
const data = tmpdir() + '/sealchat-pqui-' + Date.now();
mkdirSync(data, { recursive: true });
const electron = require('electron');
const proc = spawn(electron, [root, '--remote-debugging-port=19343'], { env: { ...process.env, SEALCHAT_DATA_DIR: data }, stdio: 'ignore' });
const wait = ms => new Promise(r => setTimeout(r, ms));
const kill = () => { try { proc.kill(); } catch {} };
setTimeout(() => { console.log('TIMEOUT'); kill(); process.exit(2); }, 180000);
let fails = 0;
const ok = (n, c, x = '') => { if (!c) { fails++; console.log('FAIL', n, x); } else console.log('  ok', n); };

let ws;
for (let i = 0; i < 80 && !ws; i++) { try { const t = await (await fetch('http://127.0.0.1:19343/json')).json(); const p = t.find(x => x.type === 'page' && /index\.html/.test(x.url)); if (p) ws = new WebSocket(p.webSocketDebuggerUrl); } catch {} await wait(500); }
if (!ws) { console.log('no window'); kill(); process.exit(1); }
if (ws.readyState !== 1) await new Promise(r => ws.addEventListener('open', r));
let id = 0; const pending = new Map(); const errors = [];
ws.addEventListener('message', e => { const m = JSON.parse(e.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text); });
const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const js = async expr => { const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true }); return r.result.result ? r.result.result.value : undefined; };
const shot = async name => { const s = await send('Page.captureScreenshot', { format: 'png' }); out && writeFileSync(out + '/' + name + '.png', Buffer.from(s.result.data, 'base64')); };
const until = async (expr, ms) => { const end = Date.now() + ms; while (Date.now() < end) { if (await js(expr)) return true; await wait(500); } return false; };
await send('Runtime.enable'); await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 760, deviceScaleFactor: 1, mobile: false });
await wait(3000);

// a throwaway key → main.js adds the post-quantum subkey (as on the first unlock after the update)
await js(`document.querySelector('[data-step=stCreate]').click()`);
await wait(500);
await js(`(() => { const s = (id, v) => { const e = document.getElementById(id); e.value = v; e.dispatchEvent(new Event('input')); }; s('newName', 'PQ Test'); s('newPass', 'pqtest-pass-123'); s('newPass2', 'pqtest-pass-123'); document.getElementById('newGo').click(); })()`);
ok('main screen', await until(`!document.getElementById('mainScreen').classList.contains('hidden')`, 60000));
ok('the new key has its post-quantum subkey', await until(`call('me:get').then(m => m.pq && m.pqInfo.subkeys.length === 1)`, 30000));
ok('home screen: "post-quantum encryption on"', await until(`/post-quantum encryption on/.test(document.getElementById('idFp').textContent)`, 10000));

// 1. Settings → You
await js(`openSettings(); true`);
ok('Settings: post-quantum box is "on"', await until(`document.getElementById('sPq').classList.contains('on') && /Post-quantum encryption: on/.test(document.getElementById('sPq').textContent)`, 10000));
const setText = await js(`document.getElementById('sPq').textContent`);
ok('Settings: names the algorithm and the subkey', /ML-KEM-768 \+ X25519/.test(setText) && /Subkey …[0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4}/.test(setText), setText);
await js(`document.getElementById('sPq').scrollIntoView({ block: 'center' }); true`); await wait(400); await shot('pq-settings-on');
// the other states, drawn from example data
const state = async info => js(`(() => { renderPqSetting({ pqInfo: ${JSON.stringify(info)} }); const b = document.getElementById('sPq'); return b.className + '|' + b.textContent; })()`);
let s = await state({ name: 'ML-KEM-768 + X25519', off: false, locked: false, subkeys: [], waiting: ['Pixel 8', 'Laptop'] });
ok('Settings: waiting for named devices', /half/.test(s) && /waiting for your other devices/.test(s) && /Pixel 8, Laptop/.test(s), s);
await wait(200); await shot('pq-settings-waiting');
s = await state({ name: 'ML-KEM-768 + X25519', off: false, locked: true, subkeys: [], waiting: [] });
ok('Settings: locked', /Unlock your key/.test(s), s);
s = await state({ name: 'ML-KEM-768 + X25519', off: true, locked: false, subkeys: [], waiting: [] });
ok('Settings: turned off', /off/.test(s), s);
await js(`document.getElementById('setBack').click(); true`);
await wait(800);

// 2. contact list mark + chat header badge
const now = Date.now();
const base = { status: 'accepted', fp: 'AB'.repeat(20), lastAt: now - 60000, lastText: 'See you tomorrow', lastDir: 'in', unread: 0, sealid: null };
const fake = [
  { ...base, id: 'c-pq', name: 'Alex Rivera', pq: true, verified: true, lastAt: now - 1000 },
  { ...base, id: 'c-classic', name: 'Sam Chen', pq: false, lastAt: now - 2000 },
];
await js(`contacts = ${JSON.stringify(fake)}; renderContacts(); true`);
ok('contact list: 🛡 next to a contact with a post-quantum key', await js(`!!document.querySelector('.contact[data-id="c-pq"] .pq-mark')`));
ok('contact list: no 🛡 for a classic contact', await js(`!document.querySelector('.contact[data-id="c-classic"] .pq-mark')`));
const head = async cid => js(`(() => { currentId = ${JSON.stringify(cid)}; document.getElementById('emptyPane').classList.add('hidden'); document.getElementById('chatPane').classList.remove('hidden'); renderContacts(); renderChatHead(contacts.find(c => c.id === currentId)); const p = document.getElementById('chPq'); return { hidden: p.classList.contains('hidden'), text: p.textContent, title: p.title }; })()`);
let h = await head('c-pq');
ok('chat header: "🛡 Post-quantum" badge', !h.hidden && /Post-quantum/.test(h.text) && /both ways/.test(h.title), JSON.stringify(h));
await wait(300); await shot('pq-list-header');
h = await head('c-classic');
ok('chat header: no badge for a classic contact', h.hidden);

// 3. the box at the top of a contact's details (all four cases)
const box = d => js(`pqBox(${JSON.stringify({ pqName: 'ML-KEM-768 + X25519', key: { pqFp: '1111 2222 3333 4444 5555 6666 7777 8888 9999 AAAA' }, ...d })})`);
let b = await box({ pq: true, mePq: true });
ok('details: both ways → highlighted, with their subkey', /pq-box on/.test(b) && /both ways/.test(b) && /…7777 8888 9999 AAAA/.test(b), b);
b = await box({ pq: true, mePq: false });
ok('details: their key only → highlighted, explains the other direction', /pq-box on/.test(b) && /for your messages to them/.test(b) && /Settings/.test(b), b);
b = await box({ pq: false, mePq: true, key: {} });
ok('details: only yours → classic, says they need 1.12.0', /Classic encryption/.test(b) && /1\.12\.0/.test(b) && !/pq-box on/.test(b), b);
b = await box({ pq: false, mePq: false, key: null });
ok('details: neither → classic', /Classic encryption/.test(b), b);
await js(`modal({ title: 'Alex Rivera', wide: true, cancel: 'Close', html: pqBox({ pq: true, mePq: true, pqName: 'ML-KEM-768 + X25519', key: { pqFp: '1111 2222 3333 4444 5555 6666 7777 8888 9999 AAAA' } }) + pqBox({ pq: false, mePq: true, pqName: 'ML-KEM-768 + X25519', key: {} }) }); true`);
await wait(500); await shot('pq-details');
ok('no script errors', errors.length === 0, errors.join(' | '));
console.log(fails ? fails + ' FAILED' : 'all post-quantum UI checks passed');
ws.close(); kill(); process.exit(fails ? 1 : 0);
