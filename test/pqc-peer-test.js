/* Seal Chat 1.12.0 self-test: post-quantum encryption between two Seal Chats
 * (fake Tor, as in core-test.js), and the linked-device rules.
 *   node test/pqc-peer-test.js                                             */
'use strict';
const os = require('os');
const fs = require('fs');
const net = require('net');
const path = require('path');
const crypto = require('crypto');
const assert = require('assert');
const { EventEmitter } = require('events');
const { Store } = require('../src/main/store');
const { Identity } = require('../src/main/identity');
const { Peer } = require('../src/main/peer');

let passed = 0;
const ok = (c, m) => { assert(c, m); passed++; console.log('  ✓', m); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, ms, what) { const end = Date.now() + ms; while (Date.now() < end) { if (await fn()) return; await sleep(50); } throw new Error('timed out: ' + what); }
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sealchat-pqc-'));
const plainProtect = { strong: false, encrypt: b => b, decrypt: b => b };

/* ---- fake Tor (as core-test.js) ---- */
const routes = new Map();
const socks = net.createServer(c => {
  c.once('data', () => {
    c.write(Buffer.from([5, 0]));
    c.once('data', d => {
      const host = d.subarray(5, 5 + d[4]).toString().replace(/\.onion$/, '');
      const port = routes.get(host);
      if (!port) { c.end(Buffer.from([5, 0xf0, 0, 1, 0, 0, 0, 0, 0, 0])); return; }
      const up = net.connect(port, '127.0.0.1', () => { c.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])); c.pipe(up); up.pipe(c); });
      up.on('error', () => c.destroy()); c.on('error', () => up.destroy());
    });
  });
});
class FakeTor extends EventEmitter {
  constructor() { super(); this.ready = true; this.socksPort = 0; }
  async publish(key, port) {
    const k = key || 'ED25519-V3:' + crypto.randomBytes(32).toString('base64');
    const onion = crypto.createHash('sha256').update(k).digest('hex').replace(/[^a-z2-7]/g, 'a').padEnd(55, 'b').slice(0, 55) + 'd';
    routes.set(onion, port); this.onion = onion; return { onion, key: k };
  }
  async unpublish() { if (this.onion) routes.delete(this.onion); }
}
async function makeNode(name, armored, pass) {
  const store = new Store(path.join(root, name), plainProtect);
  store.vault.identity = { armored, passphrase: pass };
  const identity = await new Identity().load(armored, pass);
  const tor = new FakeTor(); tor.socksPort = socks.address().port;
  const peer = new Peer({ store, identity, tor });
  await peer.start();
  // record whether each message that arrives was post-quantum encrypted
  const open = identity.open.bind(identity);
  const seen = [];
  identity.open = async (b64, sender) => { const r = await open(b64, sender); if (r.obj && r.obj.k === 'text') seen.push({ text: r.obj.text, pq: r.pq }); return r; };
  return { store, identity, tor, peer, seen };
}
/** What main.js does on unlock: add the subkey, store the key, tell the peer. */
async function upgrade(n) {
  n.store.vault.identity.armored = await n.identity.addPQ();
  n.store.saveVault();
  n.peer.pqChanged();
}

(async () => {
  await new Promise(r => socks.listen(0, '127.0.0.1', r));
  console.log('Two Seal Chats:');
  const jk = await Identity.generate({ name: 'Jeff', passphrase: 'jeff-pass-123' });
  const ak = await Identity.generate({ name: 'Ann', passphrase: 'ann-pass-1234' });
  const jeff = await makeNode('jeff', jk, 'jeff-pass-123');
  const ann = await makeNode('ann', ak, 'ann-pass-1234');
  ann.peer.addContact(jeff.peer.myId(), { note: 'hi' });
  await until(() => jeff.store.contact(ann.identity.fp), 8000, 'request');
  jeff.peer.accept(ann.identity.fp);
  await until(() => ann.store.contact(jeff.identity.fp).status === 'accepted', 8000, 'accept');
  const send = async (from, to, text) => {
    const m = from.peer.send(to.identity.fp, text);
    await until(() => to.store.chat(from.identity.fp).messages.some(x => x.id === m.id), 15000, 'deliver ' + text);
    return to.seen.find(x => x.text === text);
  };
  ok((await send(ann, jeff, 'one')).pq === false, 'before: classic (neither key has a post-quantum subkey)');

  // Jeff's Seal Chat adds a subkey (first unlock after the update)
  const fpBefore = jeff.identity.fp;
  await upgrade(jeff);
  ok(jeff.identity.hasPQ && jeff.identity.fp === fpBefore, 'Jeff: subkey added, same fingerprint / Seal Chat ID');
  ok(!ann.store.contact(jeff.identity.fp).pq, "Ann's copy of Jeff's key doesn't have it yet");
  // Ann's next message: her Seal Chat sees Jeff's new kh, fetches his key, then encrypts post-quantum
  for (const l of ann.peer.links.values()) l.destroy();
  for (const l of jeff.peer.links.values()) l.destroy();
  await sleep(300);
  const two = await send(ann, jeff, 'two');
  ok(ann.store.contact(jeff.identity.fp).pq, "Ann noticed Jeff's new key (kh in his welcome) and fetched it");
  ok(two.pq === true, 'Ann → Jeff: post-quantum encrypted');
  ok((await send(jeff, ann, 'three')).pq === false, 'Jeff → Ann: still classic (Ann has no subkey)');

  // Ann upgrades too; Jeff's next reply (over the connection Ann opened) is post-quantum
  await upgrade(ann);
  for (const l of ann.peer.links.values()) l.destroy();
  for (const l of jeff.peer.links.values()) l.destroy();
  await sleep(300);
  ok((await send(ann, jeff, 'four')).pq === true, 'Ann → Jeff: post-quantum');
  const five = await send(jeff, ann, 'five');
  ok(jeff.store.contact(ann.identity.fp).pq && five.pq === true, "Jeff noticed Ann's new key (kh in her hello) → Jeff → Ann: post-quantum");
  ok(ann.store.contact(jeff.identity.fp).khSeen === jeff.identity.keyState, 'kh remembered (no fetching again every time)');

  /* ---- linked devices: wait until all can, hand the key over classically ---- */
  console.log('Linked devices:');
  const p = jeff.peer, v = jeff.store.vault;
  const sib = { id: 'dev-other', pub: 'x', name: 'Laptop', added: Date.now(), onion: 'c'.repeat(55) + 'd' };
  v.myDevices = [...p.myDevices(), sib];
  delete v.sibPq;
  ok(!p.siblingsReadyForPQ(), "a linked device that hasn't said it can use post-quantum keys → wait");
  let checks = 0; p.on('pq-check', () => checks++);
  await p._syncApply({ e: 'hi' }, sib.id);
  ok(!p.siblingsReadyForPQ() && checks === 0, "an older device's 'hi' (no pq) → still wait");
  await p._syncApply({ e: 'hi', pq: 1 }, sib.id);
  ok(p.siblingsReadyForPQ() && checks === 1, "its 'hi' with pq: 1 → ready, and main.js is told to check");
  // 1.13.0: changing your subkey (your own / a new one) waits for level 2 on every device
  ok(p.siblingsBelowPQ().map(d => d.name).join() === 'Laptop', 'a 1.12 device (pq: 1) is named as needing 1.13.0 before you change your subkey');
  await p._syncApply({ e: 'hi', pq: 2 }, sib.id);
  ok(p.siblingsBelowPQ().length === 0 && checks === 2 && v.sibPq[sib.id] === 2, "after it updates (pq: 2) → changing your subkey is allowed");
  await p._syncApply({ e: 'hi', pq: 1 }, sib.id);
  ok(v.sibPq[sib.id] === 2, 'a level is never lowered by an older message');
  let got = null, gotImp = null; p.on('idkey', (a, imp) => { got = a; gotImp = imp; });
  await p._syncApply({ e: 'idkey', armored: 'KEY', imported: ['A'.repeat(40), 'not a fingerprint'] }, sib.id);
  ok(got === 'KEY', "an 'idkey' event from your other device is passed to main.js (which merges it)");
  ok(JSON.stringify(gotImp) === JSON.stringify(['A'.repeat(40)]), "1.13.0: with the subkeys you imported yourself (checked)");
  // the batch carrying the key goes out with classic encryption, others post-quantum
  const seal = jeff.identity.sealFor.bind(jeff.identity);
  const used = [];
  jeff.identity.sealFor = async (k, o, opts) => { used.push(!!(opts && opts.classic)); return seal(k, o, opts); };
  const fake = { request: async () => ({ t: 'ack' }) };
  await p._sendSync(fake, sib, [{ e: 'idkey', armored: v.identity.armored }]);
  await p._sendSync(fake, sib, [{ e: 'settings', s: {} }]);
  ok(used[0] === true && used[1] === false, "sync batch with 'idkey' → classic; other batches → post-quantum");
  jeff.identity.sealFor = seal;

  await jeff.peer.stop(); await ann.peer.stop();
  socks.close();
  console.log(`\n${passed} passed`);
  process.exit(0);
})().catch(e => { console.error('\nFAILED:', e && e.stack || e); process.exit(1); });
