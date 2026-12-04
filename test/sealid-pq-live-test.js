/* Seal Chat 1.14.0 ↔ Seal ID 1.6.0: the one-click "Update my Seal ID", end to end,
 * against a FRESH local Seal ID install (php -S with 'dev' => true):
 *   SEALID_URL=http://127.0.0.1:18831 SEALID_CODE=<setup code> node test/sealid-pq-live-test.js
 * Sets the Seal ID up with a Seal Chat key that has no post-quantum subkey yet,
 * then lets Seal Chat's own code add it, renew it, and update the Seal ID.       */
'use strict';
const assert = require('assert');
const sid = require('../src/main/sealid');
const { request } = require('../src/main/webhttp');
const { Identity } = require('../src/main/identity');

const BASE = process.env.SEALID_URL, CODE = process.env.SEALID_CODE;
if (!BASE || !CODE) { console.log('Set SEALID_URL and SEALID_CODE (a fresh local Seal ID 1.6.0 install).'); process.exit(2); }
const URL_ = 'https://id.example.test';                 // the identity's address (the local server plays it)
const PASS = 'test-pass-123';
let passed = 0;
const ok = (c, m) => { assert(c, m); passed++; console.log('  ✓', m); };

let cookie = '', csrf = '';
async function req(path, opts = {}) {
  const r = await fetch(BASE + '/' + path, { ...opts, headers: { ...(opts.headers || {}), Cookie: cookie } });
  const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0];
  return r;
}
async function post(path, body) {
  const r = await req(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF': csrf }, body: JSON.stringify(body) });
  return { status: r.status, ...(await r.json().catch(() => ({}))) };
}
/** Seal Chat's web requests, with the identity's https address mapped to the local server. */
const net = { http: (u, o) => request(u.replace(URL_, BASE), { ...o, allowHttp: true }) };
async function mySealId() {
  const bundle = await (await req('api.php?a=bundle')).json();
  return { state: await sid.verifyChain(bundle, URL_), bundle };
}

(async () => {
  console.log('Seal Chat → Seal ID (live):');
  const id = await new Identity().load(await Identity.generate({ name: 'Live PQ', passphrase: PASS }), PASS);
  // set up the Seal ID with the key as it is now (no post-quantum subkey yet)
  const html = await (await req('setup.php')).text();
  csrf = JSON.parse(html.match(/id="sealid-data"[^>]*>(.*?)<\/script>/s)[1]).csrf;
  assert((await post('setup.php?a=code', { code: CODE })).ok, 'setup code');
  let r = await post('setup.php?a=prepare', { url: URL_, name: 'Live PQ', bio: '', key: id.pubArmored });
  assert(r.ok, r.error);
  r = await post('setup.php?a=finish', { sig: await id.signArmored(r.payload), password: '' });
  ok(r.ok, 'Seal ID set up with the Seal Chat key (signed by Seal Chat)');

  await id.addPQ();
  let s = await mySealId();
  let pq = await sid.pqOnSealId(s.state, s.bundle, id.fp, id.pqActive.map(k => k.fp));
  ok(pq.sameKey && pq.needsUpdate && pq.missing.length === 1, 'Seal Chat sees the Seal ID lacks its new post-quantum subkey');
  let page = await (await req('index.php')).text();
  ok(!page.includes('class="badge s-pq"'), 'no post-quantum mark on the profile yet');

  r = await sid.keyUpdate(s, id, net);
  ok(r.ok && r.changed && r.pq.join() === id.pqActive.map(k => k.fp).join(), 'one click: Seal ID took the key (' + r.pq.length + ' subkey)');
  s = await mySealId();
  pq = await sid.pqOnSealId(s.state, s.bundle, id.fp, id.pqActive.map(k => k.fp));
  ok(!pq.needsUpdate, 'Seal Chat now sees its subkey on the Seal ID');
  page = await (await req('index.php')).text();
  ok(page.includes('class="badge s-pq"'), 'the profile shows the post-quantum mark');

  const old = id.pqActive[0].fp;
  await id.renewPQ();
  s = await mySealId();
  pq = await sid.pqOnSealId(s.state, s.bundle, id.fp, id.pqActive.map(k => k.fp));
  ok(pq.needsUpdate && pq.stale.join() === old, 'after a new subkey the Seal ID has the retired one');
  r = await sid.keyUpdate(s, id, net);
  ok(r.ok && r.pq.join() === id.pqActive[0].fp && r.pq_retired.join() === old, 'one click: new subkey active, old one retired on the Seal ID');
  s = await mySealId();
  ok(!(await sid.pqOnSealId(s.state, s.bundle, id.fp, id.pqActive.map(k => k.fp))).needsUpdate, 'in step again');

  console.log(`\n${passed} passed`);
  process.exit(0);
})().catch(e => { console.error('\nFAILED:', e && e.stack || e); process.exit(1); });
