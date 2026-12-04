/* Seal Chat 1.14.0 self-test: your post-quantum subkey on your Seal ID —
 * comparing it with the Seal ID's copy of your key, and the signed one-click
 * update (what Seal ID 1.6.0's api.php?a=key_update checks).
 *   node test/sealid-pq-test.js
 * Against a real Seal ID: test/sealid-pq-live-test.js                       */
'use strict';
const crypto = require('crypto');
const assert = require('assert');
const openpgp = require('openpgp');
const sid = require('../src/main/sealid');
const { Identity } = require('../src/main/identity');

let passed = 0;
const ok = (c, m) => { assert(c, m); passed++; console.log('  ✓', m); };
const rejects = async (p, re, m) => { try { await p; } catch (e) { ok(re.test(e.message), m + ' (' + e.message + ')'); return; } assert.fail(m + ': no error'); };
const PASS = 'test-pass-123';

(async () => {
  console.log('Your post-quantum subkey on your Seal ID:');
  const id = await new Identity().load(await Identity.generate({ name: 'PQ', passphrase: PASS }), PASS);
  const classicPub = id.pubArmored;                   // before the subkey: what an older Seal ID has
  await id.addPQ();
  const mine = id.pqActive.map(s => s.fp);
  const url = 'https://id.example.test';
  const state = { url, fp: id.fp };

  let r = await sid.pqOnSealId(state, { keys: { [id.fp]: classicPub } }, id.fp, mine);
  ok(r.sameKey && r.needsUpdate && r.missing.join() === mine.join() && !r.theirs.length, "Seal ID has the key without the subkey → needs the update");
  r = await sid.pqOnSealId(state, { keys: { [id.fp]: id.pubArmored } }, id.fp, mine);
  ok(r.sameKey && !r.needsUpdate && r.theirs.join() === mine.join(), 'Seal ID has it → nothing to do');
  r = await sid.pqOnSealId({ url, fp: 'A'.repeat(40) }, { keys: {} }, id.fp, mine);
  ok(!r.sameKey && !r.needsUpdate, 'a Seal ID with a different key → not ours to update');
  r = await sid.pqOnSealId(state, { keys: {} }, id.fp, mine);
  ok(r.needsUpdate && !r.theirs.length, 'key missing from the bundle → needs the update');

  // renewed: the Seal ID still lists the old (now retired) subkey as its only one
  const oldPub = id.pubArmored;
  await id.renewPQ();
  const mine2 = id.pqActive.map(s => s.fp);
  r = await sid.pqOnSealId(state, { keys: { [id.fp]: oldPub } }, id.fp, mine2);
  ok(r.needsUpdate && r.missing.join() === mine2.join() && r.stale.join() === mine.join(), 'after a new subkey: Seal ID has the retired one → needs the update');
  r = await sid.pqOnSealId(state, { keys: { [id.fp]: id.pubArmored } }, id.fp, mine2);
  ok(!r.needsUpdate && r.theirs.join() === mine2.join(), "…with the retirement on the Seal ID's copy, only the new one counts");

  // the signed update, as Seal ID checks it
  let seen = null;
  const http = async (u, opts) => { seen = { u, opts }; return { status: 200, body: Buffer.from(JSON.stringify({ ok: true, changed: true, pq: mine2, pq_retired: mine })) }; };
  const res = await sid.keyUpdate({ state }, id, { http });
  const body = JSON.parse(seen.opts.body);
  ok(res.ok && res.changed && seen.u === url + '/api.php?a=key_update' && seen.opts.method === 'POST', 'sent to api.php?a=key_update');
  ok(body.key === id.pubArmored && Number.isInteger(body.ts) && Math.abs(body.ts - Date.now() / 1000) < 5, 'with your public key (subkeys + retirements) and the time');
  const text = `sealid-key-update-v1|${url}|${id.fp}|${body.ts}|${crypto.createHash('sha256').update(body.key, 'utf8').digest('hex')}`;
  ok(sid.keyUpdateText(url, id.fp, body.ts, body.key) === text, 'the signed text is exactly what Seal ID 1.6.0 checks');
  const v = await openpgp.verify({ message: await openpgp.createMessage({ binary: Buffer.from(text, 'utf8') }), signature: await openpgp.readSignature({ armoredSignature: body.sig }), verificationKeys: await openpgp.readKey({ armoredKey: id.pubArmored }) });
  ok(await v.signatures[0].verified, 'signed with your key');

  // refusals turned into plain words
  const answer = (status, j) => async () => ({ status, body: Buffer.from(JSON.stringify(j)) });
  await rejects(sid.keyUpdate({ state }, id, { http: answer(400, { ok: false, error: 'Unknown action.' }) }), /older than 1\.6\.0/, 'an older Seal ID → "update it first"');
  await rejects(sid.keyUpdate({ state }, id, { http: answer(422, { ok: false, error: 'The time stamp is too far from this server’s clock.' }) }), /clock is off/, 'clock off → says so');
  await rejects(sid.keyUpdate({ state }, id, { http: answer(403, { ok: false, error: 'Not signed by this Seal ID’s key' }) }), /refused the update: Not signed/, 'other refusals are passed on');
  await rejects(sid.keyUpdate({ state: { url, fp: 'B'.repeat(40) } }, id, { http }), /different key/, 'a Seal ID with another key is never sent yours');

  console.log(`\n${passed} passed`);
  process.exit(0);
})().catch(e => { console.error('\nFAILED:', e && e.stack || e); process.exit(1); });
