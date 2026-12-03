// Seal Chat Web 1.5.0 UI test (with Seal Chat 1.12.1): post-quantum encryption on the phone — the
// 🛡 mark in the chat list, the "🛡 Post-quantum" label in the chat header, the box at the top of the
// contact page and the line on "My Seal Chat ID". Same set-up as web-sealid-ui-test.mjs: the real
// index.php + app.js under php -S, headless Microsoft Edge, a stand-in client with example contacts.
//   npm run test:web-pq            (screenshots: node test/web-pq-ui-test.mjs <folder>)
import { spawn } from 'node:child_process';
import { writeFileSync, mkdirSync, cpSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url));
const SITE = process.env.SITE_DIR || resolve(here, '..', '..', 'sealchat-web');
const out = process.argv[2] || null;
const tmp = join(tmpdir(), 'scweb-pq-' + Date.now());
const site = join(tmp, 'site'), dataDir = join(tmp, 'data');
mkdirSync(dataDir, { recursive: true });
cpSync(SITE, site, { recursive: true });
const fwd = p => p.split(String.fromCharCode(92)).join('/');   // Windows paths → forward slashes for PHP
writeFileSync(join(site, 'config.php'), readFileSync(join(site, 'config.php'), 'utf8').replace(/'data_dir'\s*=>\s*'[^']*'/, `'data_dir' => '${fwd(dataDir)}'`));
writeFileSync(join(dataDir, 'relay.json'), JSON.stringify({ enabled: true, code: 'test-relay-code-123456' }));
const port = 18000 + Math.floor(Math.random() * 1000);
const php = spawn('php', ['-S', '127.0.0.1:' + port], { cwd: site, stdio: 'ignore' });
const base = `http://127.0.0.1:${port}/`;
let fails = 0;
const ok = (n, c, x = '') => { if (!c) { fails++; console.log('FAIL', n, x); } else console.log('  ok', n); };
const edge = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const proc = spawn(edge, ['--headless=new', '--disable-gpu', '--hide-scrollbars', '--remote-debugging-port=19344', '--user-data-dir=' + process.env.TEMP + '/scweb-pq-' + Date.now(), 'about:blank'], { stdio: 'ignore' });
const done = code => { try { proc.kill(); } catch {} try { php.kill(); } catch {} setTimeout(() => { try { rmSync(tmp, { recursive: true, force: true }); } catch {} process.exit(code); }, 500); };
setTimeout(() => { console.log('TIMEOUT'); done(2); }, 120000);
const wait = ms => new Promise(r => setTimeout(r, ms));
let ws;
for (let i = 0; i < 40 && !ws; i++) { try { const t = await (await fetch('http://127.0.0.1:19344/json')).json(); const p = t.find(x => x.type === 'page'); if (p) ws = new WebSocket(p.webSocketDebuggerUrl); } catch {} await wait(250); }
if (ws.readyState !== 1) await new Promise(r => ws.addEventListener('open', r));
let id = 0; const pend = new Map(); const errs = [];
ws.addEventListener('message', e => { const m = JSON.parse(e.data); if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id); }
  if (m.method === 'Runtime.exceptionThrown') errs.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text); });
const send = (method, params = {}) => new Promise(r => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const js = async e => { const r = await send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true }); return r.result?.result?.value; };
const shot = async name => { if (!out) return; const s = await send('Page.captureScreenshot', { format: 'png' }); writeFileSync(out + '/' + name + '.png', Buffer.from(s.result.data, 'base64')); };
const until = async (e, ms = 8000) => { for (let t = 0; t < ms; t += 200) { if (await js(e)) return true; await wait(200); } return false; };
await send('Page.enable'); await send('Runtime.enable');

const now = Date.now();
const base0 = { status: 'accepted', lastText: 'See you tomorrow', lastDir: 'in', unread: 0, online: false, lastSeen: now - 3600e3 };
const OKSID = { url: 'https://id.example.com', ok: true, how: 'same-key', name: 'Alexandra Rivera-Montgomery', checked: now - 3600e3, aliases: [], proofs: [] };
const fake = [
  { ...base0, id: 'c-pq', name: 'Alexandra Rivera-Montgomery', verified: true, lastAt: now - 1000, pq: true, sealid: OKSID },
  { ...base0, id: 'c-classic', name: 'Sam Chen', lastAt: now - 2000, pq: false },
  { ...base0, id: 'c-old', name: 'Morgan Diaz', lastAt: now - 3000 },               // an older Seal Chat on the computer: no pq field
];
await send('Page.addScriptToEvaluateOnNewDocument', { source: `(() => {
  const FAKE = ${JSON.stringify(fake)};
  let Real = null;
  function Fake(opts) { this.h = {}; this.rec = null; this.sid = 'test'; }
  Fake.prototype.on = function (e, f) { this.h[e] = f; };
  Fake.prototype.unlock = async function () { return { me: { name: 'Test', pq: true }, contacts: FAKE, can: [], push: { on: false } }; };
  Fake.prototype.ask = async function (what, o) {
    if (what === 'history') return { msgs: [], more: false };
    if (what === 'myId') return { id: 'sealchat:' + 'a'.repeat(55) + 'd:' + 'AB'.repeat(20), handle: '', pq: true, pqName: 'ML-KEM-768 + X25519', qr: '' };
    if (what === 'contactDetails') {
      const c = FAKE.find(x => x.id === o.cid);
      const d = { contact: c, safety: '12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890', sealId: 'sealchat:' + 'a'.repeat(55) + 'd:' + 'AB'.repeat(20), theirName: '', nick: '',
        key: { name: c.name, pqFp: c.pq ? '1111 2222 3333 4444 5555 6666 7777 8888 9999 AAAA' : null } };
      if (o.cid !== 'c-old') { d.mePq = true; d.pqName = 'ML-KEM-768 + X25519'; }
      return d;
    }
    return {};
  };
  Fake.prototype.lock = Fake.prototype.stop = function () {};
  Object.defineProperty(window, 'SCClient', { configurable: true,
    set(v) { Real = v; Fake.parsePair = v.parsePair; }, get() { return Real ? Fake : undefined; } });
})();` });

await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
await send('Page.navigate', { url: base });
await wait(1500);
await js(`new Promise((res, rej) => { const r = indexedDB.open('sealchat-web', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv');
  r.onsuccess = () => { const t = r.result.transaction('kv', 'readwrite'); t.objectStore('kv').put({ name: 'Test phone', key: null, keyRaw: Array(32).fill(1) }, 'device'); t.oncomplete = () => res(true); t.onerror = () => rej(t.error); }; })`);
await send('Page.reload'); await wait(1500);
ok('PIN screen', await until(`!document.getElementById('scrLock').classList.contains('hidden')`), errs.join(' | '));
await js(`document.getElementById('lkPin').value = '123456'; document.getElementById('lkForm').requestSubmit(); true`);
ok('chat list', await until(`!document.getElementById('scrMain').classList.contains('hidden') && document.querySelectorAll('.contact').length === 3`));
ok('chat list: 🛡 for a contact with a post-quantum key', await js(`!!document.querySelector('.contact[data-id="c-pq"] .pq-mark')`));
ok('chat list: no 🛡 for classic / older', await js(`!document.querySelector('.contact[data-id="c-classic"] .pq-mark') && !document.querySelector('.contact[data-id="c-old"] .pq-mark')`));
await shot('scweb-pq-list');

const openC = async cid => { await js(`document.querySelector('.contact[data-id="${cid}"]').click(); true`); await wait(600);
  return js(`(() => { const p = document.getElementById('chPq'); return { hidden: p.classList.contains('hidden'), visible: p.offsetWidth > 0, right: p.getBoundingClientRect().right, title: document.getElementById('chTitle').getBoundingClientRect().right, text: p.textContent }; })()`); };
let h = await openC('c-pq');
ok('header: "🛡 Post-quantum" next to a long name + Seal ID, inside the header', !h.hidden && h.visible && h.right <= h.title + 1 && /🛡/.test(h.text), JSON.stringify(h));
await shot('scweb-pq-chat');
await js(`document.getElementById('btnInfo').click(); true`);
ok('contact page: "both ways" box with their subkey', await until(`!document.getElementById('ctPq').classList.contains('hidden') && /both ways/.test(document.getElementById('ctPq').textContent) && /…7777 8888 9999 AAAA/.test(document.getElementById('ctPq').textContent) && !!document.querySelector('#ctPq .pq-box.on')`));
await shot('scweb-pq-contact');
await js(`document.querySelector('#pgContact [data-close]').click(); true`); await wait(500);
h = await openC('c-classic');
ok('header: no label for a classic contact', h.hidden, JSON.stringify(h));
await js(`document.getElementById('btnInfo').click(); true`);
ok('contact page: "Classic encryption", says they need 1.12.0', await until(`/Classic encryption/.test(document.getElementById('ctPq').textContent) && /1\.12\.0/.test(document.getElementById('ctPq').textContent) && !document.querySelector('#ctPq .pq-box.on')`));
await js(`document.querySelector('#pgContact [data-close]').click(); true`); await wait(500);
h = await openC('c-old');
await js(`document.getElementById('btnInfo').click(); true`); await wait(800);
ok('contact page: nothing when the computer runs an older Seal Chat', await js(`document.getElementById('ctPq').classList.contains('hidden')`));
await js(`document.querySelector('#pgContact [data-close]').click(); true`); await wait(500);
await js(`document.querySelector('[data-act=myId]').click(); true`);
ok('My Seal Chat ID: "post-quantum encryption on"', await until(`!document.getElementById('mePq').classList.contains('hidden') && /Post-quantum encryption on/.test(document.getElementById('mePq').textContent)`));
const sw = await js(`document.documentElement.scrollWidth`);
ok('no sideways scrolling on a phone', sw <= 390, String(sw));
ok('no script errors', errs.length === 0, errs.join(' | '));
console.log(fails ? fails + ' FAILED' : 'all Seal Chat Web post-quantum checks passed');
ws.close(); done(fails ? 1 : 0);
