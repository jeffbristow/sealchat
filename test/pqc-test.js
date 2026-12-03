/* Seal Chat 1.12.0 self-test: post-quantum encryption (pqc.js, RFC 9980).
 *   node test/pqc-test.js
 *
 * Part A checks pqc.js against the RFC's own test vectors (Appendix A.2).
 * Part F is for the day OpenPGP.js supports ML-KEM-768 + X25519: it runs the
 * same vectors and our keys/messages through OpenPGP.js itself. When it
 * passes, PREFER_NATIVE in pqc.js can be set to true (see pqc.js header). */
'use strict';
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const openpgp = require('openpgp');
const pqc = require('../src/main/pqc');
const { Identity, describePublic } = require('../src/main/identity');
const I = pqc._internal;

let passed = 0;
const ok = (c, m) => { assert(c, m); passed++; console.log('  ✓', m); };
const V = JSON.parse(fs.readFileSync(path.join(__dirname, 'pqc-rfc9980-a2.json'), 'utf8'));
const bin = async armored => Buffer.from((await openpgp.unarmor(armored)).data);
const hex = b => Buffer.from(b).toString('hex');
async function throwsAsync(fn) { try { await fn(); return false; } catch { return true; } }

(async () => {
  delete process.env.SEALCHAT_PQC;
  ok(pqc.backend() === 'shim' || (pqc.nativeSupport()), 'backend: this file does algorithm 35 (OpenPGP.js ' + (pqc.nativeSupport() ? 'knows' : 'does not know') + ' it yet)');

  /* ---------------- A. RFC 9980 Appendix A.2 test vectors ---------------- */
  console.log('A. RFC 9980 A.2 (v4 Ed25519 + ML-KEM-768+X25519):');
  const sec = await openpgp.readPrivateKey({ armoredKey: V.secretKey });
  const pub = await openpgp.readKey({ armoredKey: V.publicKey });
  ok(sec.getFingerprint().toUpperCase() === V.primaryFp, 'primary key fingerprint ' + V.primaryFp.slice(-8));
  ok(pub.subkeys.length === 0, 'OpenPGP.js ' + 'alone drops the subkey (why pqc.js exists)');
  const mine = await pqc.ownSubkeys(sec, V.secretKey, '', new Date());
  ok(mine.length === 1 && mine[0].fp === V.subkeyFp, 'own subkey found, binding signature verified, secret matches its public key');
  const theirs = await pqc.theirSubkeys(pub, V.publicKey, new Date());
  ok(theirs.length === 1 && theirs[0].fp === V.subkeyFp && theirs[0].keyId === V.subkeyFp.slice(-16), 'certificate subkey found and verified (fingerprint ' + V.subkeyFp.slice(-8) + ')');
  for (const m of V.messages) {
    const b = await bin(m.armored);
    const dbg = {};
    const sk = pqc.sessionKeyFor(b, mine, dbg);
    ok(sk && sk.pq && !sk.missing, m.name + ': session key found');
    ok(hex(dbg.mlkemShare) === m.mlkemKeyShare && hex(dbg.ecdhShare) === m.ecdhKeyShare, m.name + ': ML-KEM and X25519 key shares = RFC values');
    ok(hex(dbg.kek) === m.kek, m.name + ': key combiner (SHA3-256) output = RFC value');
    ok(hex(sk.sessionKey.data) === m.sessionKey, m.name + ': unwrapped session key = RFC value');
    const r = await openpgp.decrypt({ message: await openpgp.readMessage({ binaryMessage: b }), sessionKeys: sk.sessionKey, verificationKeys: pub, expectSigned: true });
    ok(r.data === V.plaintext && await r.signatures[0].verified, m.name + ': decrypts to "Testing\\n", signature valid');
  }
  const pa = await pqc.publicArmored(pub, theirs);
  const again = await pqc.theirSubkeys(await openpgp.readKey({ armoredKey: pa }), pa, new Date());
  ok(again.length === 1 && again[0].fp === V.subkeyFp, 'publicArmored(): keeps the subkey and its signature');
  const info = await describePublic(V.publicKey);
  ok(info.pq && info.pqFps[0] === V.subkeyFp && info.keyState === pqc.keyState(V.primaryFp, [V.subkeyFp]), 'describePublic(): pq, pqFps, keyState');

  /* ---------------- B. Tampering, revocation, off switch ---------------- */
  console.log('B. Bad subkeys are ignored:');
  const pb = await bin(V.publicKey);
  const split = I.splitKey(I.readPackets(pb));
  const flip = Buffer.from(pb); flip[split.pq[0].packet.start + 4 + 600] ^= 1;     // a byte inside the ML-KEM public key
  ok((await pqc.theirSubkeys(pub, openpgp.armor(openpgp.enums.armor.publicKey, flip), new Date())).length === 0, 'changed ML-KEM public key → binding signature fails → ignored');
  const noSig = Buffer.concat([pb.subarray(0, split.pq[0].sigs[0].start)]);
  ok((await pqc.theirSubkeys(pub, openpgp.armor(openpgp.enums.armor.publicKey, noSig), new Date())).length === 0, 'subkey without its binding signature → ignored');
  // a revocation of the subkey, signed by the primary key
  const rev = new openpgp.SignaturePacket();
  rev.signatureType = openpgp.enums.signature.subkeyRevocation; rev.publicKeyAlgorithm = sec.keyPacket.algorithm; rev.hashAlgorithm = openpgp.enums.hash.sha512;
  const subBody = split.pq[0].packet.body;
  await rev.sign(sec.keyPacket, { key: sec.keyPacket, bind: { writeForHash: () => Buffer.concat([Buffer.from([0x99, subBody.length >> 8, subBody.length & 255]), subBody]) } }, new Date(), false, openpgp.config);
  const revoked = Buffer.concat([pb, I.writePacket(2, Buffer.from(rev.write()))]);
  ok((await pqc.theirSubkeys(pub, openpgp.armor(openpgp.enums.armor.publicKey, revoked), new Date())).length === 0, 'revoked subkey → ignored');
  const otherKey = await openpgp.readKey({ armoredKey: (await openpgp.generateKey({ type: 'curve25519', userIDs: [{ name: 'x' }], format: 'armored' })).publicKey });
  ok((await pqc.theirSubkeys(otherKey, V.publicKey, new Date())).length === 0, "another person's primary key can't claim this subkey");
  process.env.SEALCHAT_PQC = 'off';
  ok(pqc.backend() === 'off' && !(await describePublic(V.publicKey + ' ')).pq, 'SEALCHAT_PQC=off turns it off');
  delete process.env.SEALCHAT_PQC;

  /* ---------------- C. Building blocks ---------------- */
  console.log('C. Building blocks:');
  // RFC 3394 §4.6: 256 bits of key data with a 256-bit KEK
  const kek = Buffer.from('000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F', 'hex');
  const kd = Buffer.from('00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F', 'hex');
  const wrapped = I.keyWrap(kek, kd);
  ok(hex(wrapped).toUpperCase() === '28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21', 'AES key wrap = RFC 3394 §4.6 test value');
  ok(I.keyUnwrap(kek, wrapped).equals(kd), 'AES key unwrap');
  const bad = Buffer.from(wrapped); bad[5] ^= 1;
  ok((() => { try { I.keyUnwrap(kek, bad); return false; } catch { return true; } })(), 'key unwrap refuses a changed wrapped key');
  // our S2K + CFB open a secret key that OpenPGP.js locked (same format we write)
  const g = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ name: 'S2K' }], passphrase: 'correct horse battery', format: 'object' });
  const gsub = g.privateKey.subkeys[0].keyPacket;
  const gpk = I.readPackets(Buffer.from(g.privateKey.write())).find(p => p.tag === 7);
  const pubLen = gsub.writePublicKey().length;
  ok(gpk.body[pubLen] === 254, 'OpenPGP.js locks secret keys with S2K usage 254 (as pqc.js does)');
  const m = I.unlockSecret(gpk.body.subarray(pubLen), 'correct horse battery', null);
  const dk = await openpgp.decryptKey({ privateKey: g.privateKey, passphrase: 'correct horse battery' });
  ok(m.subarray(-32).equals(Buffer.from(dk.subkeys[0].keyPacket.privateParams.k || dk.subkeys[0].keyPacket.privateParams.d)), 'our S2K + CFB open an OpenPGP.js-locked secret key: same secret');
  ok((() => { try { I.unlockSecret(gpk.body.subarray(pubLen), 'wrong', null); return false; } catch { return true; } })(), 'wrong passphrase refused');
  const lockedByUs = I.lockSecret(Buffer.alloc(96, 7), 'pass phrase!');
  ok(I.unlockSecret(lockedByUs, 'pass phrase!', 96).equals(Buffer.alloc(96, 7)), 'lockSecret / unlockSecret round trip');
  ok(I.unlockSecret(I.lockSecret(Buffer.alloc(96, 9), ''), '', 96).equals(Buffer.alloc(96, 9)), 'no passphrase: stored with a checksum (S2K usage 0)');

  /* ---------------- D. Seal Chat identities ---------------- */
  console.log('D. Seal Chat identities:');
  const PASS = 'alice passphrase 1';
  const aliceArmored = await Identity.generate({ name: 'Alice', passphrase: PASS });
  const alice = await new Identity().load(aliceArmored, PASS);
  const bob = await new Identity().load(await Identity.generate({ name: 'Bob', passphrase: 'bob passphrase 1' }), 'bob passphrase 1');
  const fp0 = alice.fp, ks0 = alice.keyState;
  ok(!alice.hasPQ && !(await describePublic(alice.pubArmored)).pq, 'a new key starts without one (main.js adds it)');
  const t0 = Date.now();
  const stored = await alice.addPQ();
  ok(alice.hasPQ && alice.pq[0].fp.length === 40, `addPQ(): a v4 ML-KEM-768+X25519 subkey (${Date.now() - t0} ms)`);
  ok(alice.fp === fp0, 'fingerprint (Seal Chat ID) unchanged: ' + fp0.slice(-8));
  ok(alice.keyState !== ks0, 'keyState changed (contacts notice and fetch the key again)');
  const ai = await describePublic(alice.pubArmored);
  ok(ai.pq && ai.fp === fp0 && ai.canEncrypt, 'her public key now carries the subkey (and still the classic one)');
  const classicView = await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: stored }), passphrase: PASS });
  ok(classicView.isDecrypted() && classicView.getFingerprint().toUpperCase() === fp0, 'the stored key still opens in OpenPGP.js (classic part untouched)');
  const reloaded = await new Identity().load(stored, PASS);
  ok(reloaded.hasPQ && reloaded.pq[0].fp === alice.pq[0].fp, 'reloading the stored key (with the passphrase) brings the subkey back');
  ok(await throwsAsync(() => new Identity().load(stored, 'not the passphrase')), 'wrong passphrase still refused');

  // Bob → Alice: post-quantum only
  const box = await bob.sealFor(alice.pubArmored, { hi: 'post-quantum' });
  const lead = I.readPackets(Buffer.from(box, 'base64'), true).filter(p => p.tag === 1);
  ok(lead.length === 1 && lead[0].body[0] === 3 && lead[0].body[9] === 35, 'Bob → Alice: ONE session-key packet, v3, algorithm 35 (no classic fallback)');
  ok(hex(lead[0].body.subarray(1, 9)).toUpperCase() === alice.pq[0].keyId, '… addressed to her post-quantum subkey');
  const r1 = await alice.open(box, bob.pubArmored);
  ok(r1.valid && r1.pq && r1.obj.hi === 'post-quantum' && r1.signedBy === bob.fp, 'Alice opens it: signature by Bob valid, pq: true');
  ok(await throwsAsync(async () => openpgp.decrypt({ message: await openpgp.readMessage({ binaryMessage: Buffer.from(box, 'base64') }), decryptionKeys: alice.priv })), "her classic key alone can't open it");
  // Alice → Bob (no post-quantum key): classic
  const box2 = await alice.sealFor(bob.pubArmored, { hi: 'classic' });
  const lead2 = I.readPackets(Buffer.from(box2, 'base64'), true).filter(p => p.tag === 1);
  ok(lead2.length === 1 && lead2[0].body[9] !== 35, 'Alice → Bob (no subkey): classic encryption');
  const r2 = await bob.open(box2, alice.pubArmored);
  ok(r2.valid && !r2.pq && r2.obj.hi === 'classic', 'Bob opens it; pq: false');
  ok(await bob.pqFor(alice.pubArmored) && !(await alice.pqFor(bob.pubArmored)), 'pqFor()');
  // classic on request (handing a new subkey to your other devices)
  const box3 = await alice.sealFor(alice.pubArmored, { k: 'sync' }, { classic: true });
  ok(I.readPackets(Buffer.from(box3, 'base64'), true).filter(p => p.tag === 1).every(p => p.body[9] !== 35), 'sealFor(…, { classic: true }) → classic');
  ok((await alice.open(box3, alice.pubArmored)).valid, '… and still opens');
  // a device that doesn't have the subkey yet
  const oldDevice = await new Identity().load(aliceArmored, PASS);
  const box4 = await bob.sealFor(alice.pubArmored, { x: 1 });
  let why = '';
  try { await oldDevice.open(box4, bob.pubArmored); } catch (e) { why = e.message; }
  ok(/post-quantum key this device does not have/.test(why), 'a device without the subkey says so clearly');

  // linked devices: both made a subkey → merged both ways
  const devB = oldDevice;
  const storedB = await devB.addPQ();
  ok(devB.hasPQ && devB.pq[0].fp !== alice.pq[0].fp, 'second device made its own subkey (a race)');
  ok(await devB.mergeKey(stored) && devB.pq.length === 2, 'device B merges device A\'s key: 2 subkeys');
  ok(await alice.mergeKey(storedB) && alice.pq.length === 2, 'device A merges device B\'s key: 2 subkeys');
  ok(await alice.mergeKey(devB.privArmored) === null, 'merging again: nothing new');
  const boxN = await bob.sealFor(alice.pubArmored, { both: 1 });
  ok((await alice.open(boxN, bob.pubArmored)).valid && (await devB.open(boxN, bob.pubArmored)).valid, 'messages to the newest subkey open on both devices');
  ok(await throwsAsync(() => alice.mergeKey('-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nnot a key\n-----END PGP PRIVATE KEY BLOCK-----')), 'merging refuses something that is not a key');
  const mallory = await new Identity().load(await Identity.generate({ name: 'Mallory', passphrase: 'mallory pass 1' }), 'mallory pass 1');
  await mallory.addPQ();
  ok(await throwsAsync(() => alice.mergeKey(mallory.privArmored)), "merging refuses another person's key");
  ok(await devB.mergeKey(await (async () => { const x = await new Identity().load(aliceArmored, PASS); x._pass = 'other passphrase'; return pqc.addSubkey(aliceArmored, x.priv, 'other passphrase', new Date()); })()) === null, 'a subkey locked with another passphrase is not taken over');

  // an RSA key (imported keys can be RSA)
  const rsa = await openpgp.generateKey({ type: 'rsa', rsaBits: 2048, userIDs: [{ name: 'RSA' }], passphrase: 'rsa passphrase', format: 'armored' });
  const carol = await new Identity().load(rsa.privateKey, 'rsa passphrase');
  await carol.addPQ();
  ok(carol.hasPQ && (await describePublic(carol.pubArmored)).pq, 'RSA primary key: subkey added and verified');
  ok((await carol.open(await bob.sealFor(carol.pubArmored, { r: 1 }), bob.pubArmored)).pq, 'RSA key: post-quantum message round trip');
  // a key without a passphrase
  const naked = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ name: 'Nopass' }], format: 'armored' });
  const dave = await new Identity().load(naked.privateKey, '');
  const ds = await dave.addPQ();
  ok((await new Identity().load(ds, '')).hasPQ, 'key without a passphrase: subkey stored with a checksum, reloads');
  // v6 keys: not (yet)
  const v6 = await openpgp.generateKey({ type: 'curve25519', userIDs: [{ name: 'V6' }], passphrase: 'v6 passphrase!', format: 'armored', config: { v6Keys: true } });
  const erin = await new Identity().load(v6.privateKey, 'v6 passphrase!');
  ok(await throwsAsync(() => erin.addPQ()), 'v6 keys: refused for now (RFC 9980 wants v6 subkeys there)');

  /* ---------------- E. Timing ---------------- */
  console.log('E. Speed:');
  let t = Date.now();
  for (let i = 0; i < 20; i++) await bob.sealFor(alice.pubArmored, { i });
  const enc = (Date.now() - t) / 20;
  const boxes = []; for (let i = 0; i < 20; i++) boxes.push(await bob.sealFor(alice.pubArmored, { i }));
  t = Date.now();
  for (const b of boxes) await alice.open(b, bob.pubArmored);
  const dec = (Date.now() - t) / 20;
  ok(enc < 200 && dec < 200, `encrypt ${enc.toFixed(1)} ms, decrypt ${dec.toFixed(1)} ms per message; ${Buffer.from(boxes[0], 'base64').length - Buffer.from(await bob.sealFor(bob.pubArmored, { i: 0 }), 'base64').length} bytes more than classic`);

  /* ---------------- F. OpenPGP.js native (once it supports algorithm 35) ---------------- */
  console.log('F. OpenPGP.js native support:');
  if (!pqc.nativeSupport()) {
    console.log('  · ' + openpgp.config.versionString + ' has no ML-KEM-768 + X25519 yet — skipped. When it does, these checks run and decide whether PREFER_NATIVE can be turned on.');
  } else {
    const nsec = await openpgp.readPrivateKey({ armoredKey: V.secretKey });
    const nr = await openpgp.decrypt({ message: await openpgp.readMessage({ armoredMessage: V.messages[0].armored }), decryptionKeys: nsec, verificationKeys: pub });
    ok(nr.data === V.plaintext, 'native: decrypts RFC A.2.3');
    const ak = await openpgp.decryptKey({ privateKey: await openpgp.readPrivateKey({ armoredKey: alice.privArmored }), passphrase: PASS });
    ok(ak.subkeys.some(s => s.keyPacket.algorithm === pqc.ALG), 'native: reads the subkeys pqc.js made (and our passphrase lock)');
    const nmsg = await openpgp.decrypt({ message: await openpgp.readMessage({ binaryMessage: Buffer.from(boxN, 'base64') }), decryptionKeys: ak, verificationKeys: bob.pub });
    ok(JSON.parse(nmsg.data).both === 1, 'native: opens a message pqc.js encrypted');
    const nenc = await openpgp.encrypt({ message: await openpgp.createMessage({ text: '{"n":1}' }), encryptionKeys: await openpgp.readKey({ armoredKey: alice.pubArmored }), format: 'binary' });
    ok(pqc.sessionKeyFor(Buffer.from(nenc), alice.pq) && pqc.sessionKeyFor(Buffer.from(nenc), alice.pq).sessionKey, 'native: encrypts to the subkey, and pqc.js opens that');
  }

  console.log(`\n${passed} passed`);
})().catch(e => { console.error('\nFAILED:', e && e.stack || e); process.exit(1); });
