/* Seal Chat 1.13.0 self-test: using your own post-quantum subkey
 * (made in another OpenPGP program) instead of Seal Chat's, retiring old
 * subkeys, making a new Seal Chat one, and linked devices agreeing.
 *   node test/pqc-import-test.js                                           */
'use strict';
const assert = require('assert');
const openpgp = require('openpgp');
const pqc = require('../src/main/pqc');
const { Identity, describePublic } = require('../src/main/identity');
const { readPackets, splitKey, armorPrivate, binaryOf, PUB_LEN, TAG, lockSecret, checkSubkey } = pqc._internal;

let passed = 0;
const ok = (c, m) => { assert(c, m); passed++; console.log('  ✓', m); };
async function throwsCode(p, code, m) {
  try { await p; } catch (e) { ok(e.code === code, `${m} → ${code} ("${String(e.message).slice(0, 70)}…")`); return e; }
  assert.fail(m + ': did not throw');
}
const P = 'seal-chat-passphrase-1', Q = 'my-own-subkey-pass-2';

/** "Another OpenPGP program": the same primary key, plus an algorithm-35 subkey locked with its own passphrase. */
async function foreignExport(baseArmored, pass, subPass) {
  const k = await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: baseArmored }), passphrase: pass });
  return pqc.addSubkey(baseArmored, k, subPass, new Date());
}
/** The export with the subkey's secret part changed (simulates other locking methods). */
async function tamper(armored, fn) {
  const bin = Buffer.from(await binaryOf(armored));
  const pk = readPackets(bin).find(p => p.tag === TAG.SECRET_SUBKEY && p.body.length > PUB_LEN && p.body[5] === 35);
  fn(pk.body.subarray(PUB_LEN));
  return armorPrivate(bin);
}

(async () => {
  console.log('Post-quantum subkey import (1.13.0)');
  const base = await Identity.generate({ name: 'Import Test', passphrase: P });

  // --- A Seal Chat key with Seal Chat's own subkey
  const me = await new Identity().load(base, P);
  const withOwn = await me.addPQ();
  const s1 = me.pqActive[0].fp;
  const oldPub = me.pubArmored, oldState = me.keyState;
  ok(me.hasPQ && me.pq.length === 1, 'Seal Chat made its own subkey');
  // a contact's message, sealed to that subkey before the switch
  const contact = await new Identity().load(await Identity.generate({ name: 'Contact', passphrase: P }), P);
  const before = await contact.sealFor(oldPub, { k: 'text', t: 'sent before the switch' });

  // --- The user's own subkey, made "elsewhere", locked with a different passphrase
  const file = await foreignExport(base, P, Q);
  await throwsCode(me.importPQ(file), 'NEED_PASSPHRASE', 'asks for the passphrase of the file');
  await throwsCode(me.importPQ(file, 'wrong one'), 'WRONG_PASSPHRASE', 'a wrong file passphrase is refused');
  ok(me.pqActive.length === 1 && me.pqActive[0].fp === s1, 'nothing changed after the refusals');

  const r = await me.importPQ(file, Q);
  ok(r.fp !== s1, 'imported a different subkey');
  ok(me.pqActive.length === 1 && me.pqActive[0].fp === r.fp, 'the imported subkey is now the only active one');
  ok(me.pq.some(s => s.fp === s1 && s.retired === 'revoked'), "Seal Chat's own subkey is retired (revoked), but kept");
  ok(me.keyState !== oldState, 'the key state changed (contacts refetch the key)');

  // stored text: subkey re-locked with the Seal Chat passphrase (no second passphrase to remember)
  const again = await new Identity().load(r.armored, P);
  ok(again.pqActive[0] && again.pqActive[0].fp === r.fp, 'reloads with the Seal Chat passphrase alone');
  const g = splitKey(readPackets(await binaryOf(r.armored))).pq.find(x => pqc._internal.fpV4(x.packet.body.subarray(0, PUB_LEN)) === r.fp);
  let qOpens = true; try { pqc._internal.unlockSecret(g.packet.body.subarray(PUB_LEN), Q, 96); } catch { qOpens = false; }
  ok(!qOpens, "the file's passphrase no longer opens the stored copy");

  // contacts see only the new subkey; the old one carries a standard revocation
  const d = await describePublic(me.pubArmored);
  ok(d.pq && d.pqFps.length === 1 && d.pqFps[0] === r.fp, 'contacts see only the imported subkey');
  const pubKey = await openpgp.readKey({ armoredKey: me.pubArmored });
  const groups = splitKey(readPackets(await binaryOf(me.pubArmored))).pq;
  const seen = await Promise.all(groups.map(x => checkSubkey(pubKey, x, new Date(), { keepRetired: true })));
  ok(seen.some(s => s && s.fp === s1 && s.retired === 'revoked'), 'the public key carries the old subkey with its revocation');
  ok(await contact.pqFor(me.pubArmored), 'a contact still uses post-quantum encryption to you');

  // messages: old ones still open; new ones go to the imported subkey
  const o1 = await me.open(before, contact.pubArmored);
  ok(o1.obj.t === 'sent before the switch' && o1.pq && o1.valid, 'a message sent to the retired subkey still opens');
  const after = await contact.sealFor(me.pubArmored, { k: 'text', t: 'after' });
  const pk = readPackets(Buffer.from(after, 'base64'), true).find(p => p.tag === TAG.PKESK);
  ok(pk.body.subarray(1, 9).toString('hex').toUpperCase() === r.fp.slice(-16), 'new messages are encrypted to the imported subkey');
  ok((await me.open(after, contact.pubArmored)).obj.t === 'after', 'and open');

  // --- Refusals, each with its reason
  await throwsCode(me.importPQ(file, Q), 'ALREADY', 'the same file twice');
  await throwsCode(me.importPQ(withOwn, P), 'ALREADY', 'a retired subkey cannot come back');
  await throwsCode(me.importPQ('hello'), 'NOT_KEY', 'not a key');
  await throwsCode(me.importPQ(base, P), 'NO_PQ', 'a key without a post-quantum subkey');
  const other = await Identity.generate({ name: 'Someone else', passphrase: P });
  await throwsCode(me.importPQ(await foreignExport(other, P, P), P), 'OTHER_KEY', 'a different main key');
  const fresh = await foreignExport(base, P, Q);
  await throwsCode(me.importPQ((await describePublic(fresh)).armored, Q), 'NO_SECRET', 'only the public part (public key export)');
  await throwsCode(me.importPQ(await tamper(fresh, s => { s[0] = 253; }), Q), 'AEAD', 'AEAD-locked subkey');
  await throwsCode(me.importPQ(await tamper(fresh, s => { s[2] = 4; }), Q), 'ARGON2', 'Argon2-locked subkey');
  await throwsCode(me.importPQ(await tamper(fresh, s => { s[2] = 101; }), Q), 'STUB', 'secret on a smartcard (gnu-dummy)');
  await throwsCode(me.importPQ(await tamper(fresh, s => { s[s.length - 3] ^= 1; }), Q), 'WRONG_PASSPHRASE', 'damaged secret is not accepted');
  ok(me.pqActive.length === 1 && me.pqActive[0].fp === r.fp, 'refusals leave the key unchanged');

  // an unprotected export (what some programs write when you remove the passphrase for the export)
  const k2 = await new Identity().load(base, P);
  const bare = await (async () => {
    const bin = Buffer.from(await binaryOf(fresh));
    const g2 = splitKey(readPackets(bin)).pq[0];
    const m = pqc._internal.unlockSecret(g2.packet.body.subarray(PUB_LEN), Q, 96);
    const body = Buffer.concat([g2.packet.body.subarray(0, PUB_LEN), lockSecret(m, '')]);
    const parts = readPackets(bin).map(p => p.start === g2.packet.start ? pqc._internal.writePacket(TAG.SECRET_SUBKEY, body) : pqc._internal.writePacket(p.tag, p.body));
    return armorPrivate(Buffer.concat(parts));
  })();
  const r2 = await k2.importPQ(bare);
  ok(k2.pqActive.length === 1 && k2.pqActive[0].fp === r2.fp, 'an export without a passphrase imports without asking');
  // binary file (a .gpg / .key export)
  const k3 = await new Identity().load(base, P);
  const r3 = await k3.importPQ(Buffer.from(await binaryOf(fresh)), Q);
  ok(k3.pqActive[0].fp === r3.fp, 'a binary export works too');

  // --- Going back to a subkey made by Seal Chat
  const imported = r.fp;
  const n = await me.renewPQ();
  ok(n.fp !== imported && me.pqActive.length === 1 && me.pqActive[0].fp === n.fp, 'a new Seal Chat subkey is the only active one');
  ok(me.pq.find(s => s.fp === imported).retired === 'revoked', 'the imported one is retired');
  ok((await me.open(after, contact.pubArmored)).obj.t === 'after', 'messages to the imported subkey still open');

  // --- Linked devices: the other device takes over the import and the retirement, and nothing comes back
  const devB = await new Identity().load(withOwn, P);                 // still has only Seal Chat's first subkey
  const merged = await devB.mergeKey(r.armored);
  ok(merged && devB.pqActive.length === 1 && devB.pqActive[0].fp === imported, 'other device: imported subkey active');
  ok(devB.pq.find(s => s.fp === s1).retired === 'revoked', 'other device: old subkey retired there too');
  ok(devB.keyState === pqc.keyState(devB.fp, [imported]), 'other device: same key state as this one had');
  const back = await new Identity().load(r.armored, P);
  ok((await back.mergeKey(withOwn)) === null, 'an older copy of the key changes nothing (the retired subkey stays retired)');
  const devC = await new Identity().load(withOwn, P);
  await devC.mergeKey(me.privArmored);                                  // after the renew: three subkeys, two retired
  ok(devC.pqActive.length === 1 && devC.pqActive[0].fp === n.fp && devC.pq.length === 3, 'a device that missed both changes catches up in one go');

  // --- The stored key stays readable by OpenPGP.js (and so by other programs)
  const plain = await openpgp.readPrivateKey({ armoredKey: me.privArmored });
  ok(plain.getFingerprint().toUpperCase() === me.fp, 'OpenPGP.js still reads the key (same fingerprint)');

  console.log(`\n${passed} checks passed`);
})().catch(e => { console.error('\nFAILED:', e); process.exit(1); });
