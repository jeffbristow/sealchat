/* =====================================================================
 * Seal Chat — pqc.js   (post-quantum encryption, RFC 9980, 1.12.0)
 * ---------------------------------------------------------------------
 * Someone who records encrypted messages today could read them once a
 * large quantum computer exists ("harvest now, decrypt later"). RFC 9980
 * (June 2026) adds post-quantum encryption to OpenPGP: an encryption
 * subkey of type ML-KEM-768 + X25519 (algorithm 35). An attacker has to
 * break BOTH ML-KEM-768 (post-quantum) and X25519 (classic) to read a
 * message.
 *
 * Seal Chat adds one such subkey to your existing key:
 *   - your key's fingerprint, and so your Seal Chat ID, does NOT change
 *     (RFC 9980 §3.5 allows algorithm 35 subkeys on v4 keys, Appendix A.2);
 *   - messages to a contact whose key has one are encrypted ONLY to it
 *     (mixing in a classic key would undo the protection, §3.1);
 *   - contacts on older versions keep getting classic encryption.
 *
 * OPENPGP.JS LATER. OpenPGP.js (6.3.x) can't do algorithm 35 yet: it reads
 * such keys but silently drops the subkey. Until it can, this file does the
 * algorithm-35 parts itself and OpenPGP.js does everything else (signing,
 * the encrypted data packet, decryption with a known session key).
 * Everything written is the RFC 9980 format byte for byte (keys, subkey
 * binding signatures, secret subkeys locked with your passphrase,
 * session-key packets), so:
 *   - keys and messages made now stay readable by OpenPGP.js, GnuPG and
 *     Sequoia once they support it, and
 *   - switching is one constant: when an OpenPGP.js release supports it and
 *     `node test/pqc-test.js` passes its "native" checks, set PREFER_NATIVE
 *     below to true. backend() then returns 'native' and Seal Chat lets
 *     OpenPGP.js read the subkeys, encrypt and decrypt by itself; only
 *     adding a subkey to an existing key stays here (a standard packet).
 *
 * Primitives: ML-KEM-768 from @noble/post-quantum 0.4.1 (pure JavaScript;
 * the last version that works with require() and on the Android app's
 * Node 18), X25519 from @noble/curves, SHA3-256 from sha3.js (Electron's
 * crypto has none), AES from Node's crypto ('aes-*-ecb' only; Electron's
 * BoringSSL has no CFB or key-wrap modes, so those are built on it).
 * All randomness comes from crypto.randomBytes and is passed in explicitly.
 *
 * Sections:
 *   1. Backend: this file now, OpenPGP.js later
 *   2. Packets (OpenPGP framing, fingerprints, armor)
 *   3. AES helpers (block, CFB, key wrap) and passphrase locking (S2K)
 *   4. ML-KEM-768 + X25519 (RFC 9980 §4.2)
 *   5. Keys: find, check, add and merge post-quantum subkeys
 *   6. Messages: encrypt to / find the session key with a PQ subkey
 * ===================================================================== */
'use strict';

const crypto = require('crypto');
const openpgp = require('openpgp');
const { ml_kem768 } = require('@noble/post-quantum/ml-kem');
const { x25519 } = require('@noble/curves/ed25519');
const { sha3_256 } = require('./sha3');

/* =================================================================
 * 1. BACKEND
 * ================================================================= */
const ALG = 35;                                   // ML-KEM-768 + X25519
const NAME = 'ML-KEM-768 + X25519';
// Flip to true once OpenPGP.js supports algorithm 35 and the "native" part
// of test/pqc-test.js passes with it. See the header.
const PREFER_NATIVE = false;

/** Does the installed OpenPGP.js know algorithm 35? */
function nativeSupport() {
  try { return Object.values(openpgp.enums.publicKey).includes(ALG); } catch { return false; }
}
/**
 * 'shim' (this file does algorithm 35), 'native' (OpenPGP.js does) or 'off'.
 * SEALCHAT_PQC=off|shim|native overrides it (tests).
 */
function backend() {
  const env = String(process.env.SEALCHAT_PQC || '').toLowerCase();
  if (env === 'off') return 'off';
  if (env === 'shim') return 'shim';
  if (env === 'native') return nativeSupport() ? 'native' : 'shim';
  return PREFER_NATIVE && nativeSupport() ? 'native' : 'shim';
}

/* =================================================================
 * 2. PACKETS
 * ================================================================= */
const TAG = { PKESK: 1, SIG: 2, SKESK: 3, SECRET_KEY: 5, PUBLIC_KEY: 6, SECRET_SUBKEY: 7, MARKER: 10, PUBLIC_SUBKEY: 14 };
const PUB_LEN = 1 + 4 + 1 + 32 + 1184;            // v4 public part of an algorithm-35 key: 1222 bytes

/**
 * Reads OpenPGP packets → [{ tag, body, start, end }].
 * leadOnly: stop at the first packet that isn't a session-key packet (a
 * message's encrypted data may use partial lengths, which aren't needed here).
 */
function readPackets(buf, leadOnly = false) {
  buf = Buffer.from(buf.buffer, buf.byteOffset, buf.length);
  const out = [];
  let p = 0;
  while (p < buf.length) {
    const start = p, h = buf[p++];
    if (!(h & 0x80)) throw new Error('Not an OpenPGP packet');
    let tag, len = null;
    if (h & 0x40) {                                // new format
      tag = h & 0x3f;
      const o = buf[p++];
      if (o < 192) len = o;
      else if (o < 224) len = ((o - 192) << 8) + buf[p++] + 192;
      else if (o === 255) { len = buf.readUInt32BE(p); p += 4; }
    } else {                                       // old format
      tag = (h >> 2) & 0x0f;
      const lt = h & 3;
      if (lt === 0) len = buf[p++];
      else if (lt === 1) { len = buf.readUInt16BE(p); p += 2; }
      else if (lt === 2) { len = buf.readUInt32BE(p); p += 4; }
    }
    const lead = tag === TAG.PKESK || tag === TAG.SKESK || tag === TAG.MARKER;
    if (leadOnly && !lead) { out.push({ tag, body: null, start, end: buf.length, data: true }); break; }
    if (len === null) throw new Error('Unexpected partial-length packet');
    if (p + len > buf.length) throw new Error('Truncated OpenPGP packet');
    out.push({ tag, body: buf.subarray(p, p + len), start, end: p + len });
    p += len;
  }
  return out;
}

/** One packet, new-format header. */
function writePacket(tag, body) {
  const n = body.length;
  let head;
  if (n < 192) head = [n];
  else if (n < 8384) { const m = n - 192; head = [(m >> 8) + 192, m & 0xff]; }
  else head = [255, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  return Buffer.concat([Buffer.from([0xc0 | tag, ...head]), Buffer.from(body)]);
}

/** v4 fingerprint (SHA-1 over 0x99 + length + public key body), upper-case hex. */
function fpV4(pubBody) {
  return crypto.createHash('sha1').update(Buffer.from([0x99, pubBody.length >> 8, pubBody.length & 0xff])).update(pubBody).digest('hex').toUpperCase();
}

async function binaryOf(armoredOrBinary) {
  if (typeof armoredOrBinary !== 'string') return Buffer.from(armoredOrBinary);
  const { data } = await openpgp.unarmor(armoredOrBinary);
  return Buffer.from(data);
}
const armorPublic = bin => openpgp.armor(openpgp.enums.armor.publicKey, bin);
const armorPrivate = bin => openpgp.armor(openpgp.enums.armor.privateKey, bin);

/** Is this (sub)key packet a v4 algorithm-35 key? */
function isPqKeyPacket(pk) {
  if (pk.tag !== TAG.PUBLIC_SUBKEY && pk.tag !== TAG.SECRET_SUBKEY) return false;
  const b = pk.body;
  return b.length >= PUB_LEN && b[0] === 4 && b[5] === ALG && (pk.tag === TAG.SECRET_SUBKEY || b.length === PUB_LEN);
}

/**
 * Splits a key's packets: { classic: [packets], pq: [{ packet, sigs: [packets] }] }.
 * Each algorithm-35 subkey takes the signatures that follow it.
 */
function splitKey(packets) {
  const classic = [], pq = [];
  let cur = null;
  for (const pk of packets) {
    if (pk.tag === TAG.SIG) { if (cur) cur.sigs.push(pk); else classic.push(pk); continue; }
    if (isPqKeyPacket(pk)) { cur = { packet: pk, sigs: [] }; pq.push(cur); continue; }
    cur = null;
    classic.push(pk);
  }
  return { classic, pq };
}

/* =================================================================
 * 3. AES HELPERS + PASSPHRASE LOCKING (S2K)
 * ================================================================= */
const AES = { 7: ['aes-128-ecb', 16, 'aes128'], 8: ['aes-192-ecb', 24, 'aes192'], 9: ['aes-256-ecb', 32, 'aes256'] };
const HASH = { 2: 'sha1', 8: 'sha256', 9: 'sha384', 10: 'sha512', 11: 'sha224' };

function aesEcb(key, decrypt) {
  const name = { 16: 'aes-128-ecb', 24: 'aes-192-ecb', 32: 'aes-256-ecb' }[key.length];
  const c = decrypt ? crypto.createDecipheriv(name, key, null) : crypto.createCipheriv(name, key, null);
  c.setAutoPadding(false);
  return block => c.update(block);
}

/** Plain CFB-128 (what OpenPGP uses for locked secret keys), on top of AES-ECB. */
function cfb(key, iv, data, decrypt) {
  const enc = aesEcb(key, false);
  const out = Buffer.alloc(data.length);
  let prev = Buffer.from(iv);
  for (let off = 0; off < data.length; off += 16) {
    const ks = enc(prev);
    const chunk = data.subarray(off, off + 16);
    for (let i = 0; i < chunk.length; i++) out[off + i] = chunk[i] ^ ks[i];
    prev = decrypt ? Buffer.from(chunk) : out.subarray(off, off + 16);
  }
  return out;
}

/** AES key wrap (RFC 3394) with its 64-bit integrity check. */
const KW_IV = Buffer.from('a6a6a6a6a6a6a6a6', 'hex');
function keyWrap(kek, plain) {
  if (plain.length % 8 || plain.length < 16) throw new Error('Key wrap needs a multiple of 8 bytes');
  const enc = aesEcb(kek, false), n = plain.length / 8;
  let A = Buffer.from(KW_IV);
  const R = []; for (let i = 0; i < n; i++) R.push(Buffer.from(plain.subarray(i * 8, i * 8 + 8)));
  for (let j = 0; j <= 5; j++) {
    for (let i = 0; i < n; i++) {
      const B = enc(Buffer.concat([A, R[i]]));
      A = B.subarray(0, 8); const t = BigInt(n * j + i + 1);
      A = Buffer.from((A.readBigUInt64BE() ^ t).toString(16).padStart(16, '0'), 'hex');
      R[i] = B.subarray(8, 16);
    }
  }
  return Buffer.concat([A, ...R]);
}
function keyUnwrap(kek, wrapped) {
  if (wrapped.length % 8 || wrapped.length < 24) throw new Error('Bad wrapped key');
  const dec = aesEcb(kek, true), n = wrapped.length / 8 - 1;
  let A = Buffer.from(wrapped.subarray(0, 8));
  const R = []; for (let i = 0; i < n; i++) R.push(Buffer.from(wrapped.subarray(8 + i * 8, 16 + i * 8)));
  for (let j = 5; j >= 0; j--) {
    for (let i = n - 1; i >= 0; i--) {
      const t = BigInt(n * j + i + 1);
      const Ax = Buffer.from((A.readBigUInt64BE() ^ t).toString(16).padStart(16, '0'), 'hex');
      const B = dec(Buffer.concat([Ax, R[i]]));
      A = B.subarray(0, 8); R[i] = B.subarray(8, 16);
    }
  }
  if (!crypto.timingSafeEqual(A, KW_IV)) throw new Error('Key unwrap integrity check failed');
  return Buffer.concat(R);
}

/** OpenPGP S2K: simple (0), salted (1) or iterated+salted (3) → a key of keyLen bytes. */
function s2k(passphrase, type, hashId, salt, countByte, keyLen) {
  const hname = HASH[hashId];
  if (!hname) throw new Error('Unsupported S2K hash ' + hashId);
  const data = Buffer.concat([type === 0 ? Buffer.alloc(0) : salt, Buffer.from(String(passphrase), 'utf8')]);
  let count = type === 3 ? (16 + (countByte & 15)) << ((countByte >> 4) + 6) : data.length;
  if (count < data.length) count = data.length;
  // hash `count` bytes of data repeated — fed in big chunks, it's fast
  const reps = Math.max(1, Math.floor(65536 / Math.max(1, data.length)));
  const chunk = Buffer.concat(Array(reps).fill(data));
  const parts = [];
  let have = 0;
  for (let i = 0; have < keyLen; i++) {
    const h = crypto.createHash(hname);
    if (i) h.update(Buffer.alloc(i));
    let left = count;
    while (left > 0) { const n = Math.min(left, chunk.length); h.update(chunk.subarray(0, n)); left -= n; }
    const d = h.digest(); parts.push(d); have += d.length;
  }
  return Buffer.concat(parts).subarray(0, keyLen);
}

const S2K_COUNT = 224;      // same work factor as OpenPGP.js's default (about 16 MB hashed)

/** Locks secret key material the v4 way: S2K usage 254, AES-256, iterated+salted SHA-256, SHA-1 check. */
function lockSecret(material, passphrase) {
  if (!passphrase) {
    let sum = 0; for (const b of material) sum = (sum + b) & 0xffff;
    return Buffer.concat([Buffer.from([0]), material, Buffer.from([sum >> 8, sum & 0xff])]);
  }
  const salt = crypto.randomBytes(8), iv = crypto.randomBytes(16);
  const key = s2k(passphrase, 3, 8, salt, S2K_COUNT, 32);
  const plain = Buffer.concat([material, crypto.createHash('sha1').update(material).digest()]);
  return Buffer.concat([Buffer.from([254, 9, 3, 8]), salt, Buffer.from([S2K_COUNT]), iv, cfb(key, iv, plain, false)]);
}

/** The secret part of a v4 secret key packet (after the public part) → material. Throws on a wrong passphrase. */
function unlockSecret(secretPart, passphrase, materialLen) {
  const b = secretPart;
  const usage = b[0];
  if (usage === 0) {
    const m = b.subarray(1, 1 + materialLen), ck = b.subarray(1 + materialLen, 3 + materialLen);
    let sum = 0; for (const x of m) sum = (sum + x) & 0xffff;
    if (ck.length !== 2 || ck.readUInt16BE(0) !== sum) throw new Error('Damaged secret key');
    return Buffer.from(m);
  }
  if (usage !== 254 && usage !== 255) throw new Error('This secret subkey is locked in a way Seal Chat cannot open yet');
  const sym = b[1], alg = AES[sym];
  if (!alg) throw new Error('Unsupported cipher for the secret subkey');
  let p = 2;
  const type = b[p++], hashId = b[p++];
  let salt = Buffer.alloc(0), count = 0;
  if (type === 1 || type === 3) { salt = b.subarray(p, p + 8); p += 8; }
  if (type === 3) count = b[p++];
  if (type !== 0 && type !== 1 && type !== 3) throw new Error('Unsupported S2K type ' + type);
  const iv = b.subarray(p, p + 16); p += 16;
  const key = s2k(passphrase || '', type, hashId, salt, count, alg[1]);
  const plain = cfb(key, iv, b.subarray(p), true);
  if (materialLen == null) materialLen = plain.length - (usage === 254 ? 20 : 2);   // (tests: any key type)
  const m = plain.subarray(0, materialLen);
  if (usage === 254) {
    const want = crypto.createHash('sha1').update(m).digest();
    if (plain.length !== materialLen + 20 || !crypto.timingSafeEqual(plain.subarray(materialLen), want)) throw new Error('Wrong passphrase');
  } else {
    let sum = 0; for (const x of m) sum = (sum + x) & 0xffff;
    if (plain.length !== materialLen + 2 || plain.readUInt16BE(materialLen) !== sum) throw new Error('Wrong passphrase');
  }
  return Buffer.from(m);
}

/* =================================================================
 * 4. ML-KEM-768 + X25519 (RFC 9980 §4.2)
 * ================================================================= */
const DOMSEP = Buffer.from('OpenPGPCompositeKDFv1', 'utf8');

/** KEK = SHA3-256(mlkemKeyShare ‖ ecdhKeyShare ‖ ecdhCipherText ‖ ecdhPublicKey ‖ algId ‖ domSep ‖ len(domSep)) — §4.2.1 */
function combine(mlkemShare, ecdhShare, ecdhCipherText, ecdhPublicKey) {
  return sha3_256(Buffer.concat([mlkemShare, ecdhShare, ecdhCipherText, ecdhPublicKey, Buffer.from([ALG]), DOMSEP, Buffer.from([DOMSEP.length])]));
}

/** §4.2.3 steps 5–7 → { ecdhCipherText, mlkemCipherText, kek } */
function encapsulate(pub) {
  const v = crypto.randomBytes(32);
  const V = Buffer.from(x25519.getPublicKey(v));
  const X = Buffer.from(x25519.getSharedSecret(v, pub.ecdh));
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(pub.mlkem, crypto.randomBytes(32));
  return { ecdhCipherText: V, mlkemCipherText: Buffer.from(cipherText), kek: combine(Buffer.from(sharedSecret), X, V, pub.ecdh) };
}

/** §4.2.4 steps 7–9 → { kek, mlkemShare, ecdhShare } */
function decapsulate(sec, ecdhCipherText, mlkemCipherText) {
  const X = Buffer.from(x25519.getSharedSecret(sec.ecdhSecret, ecdhCipherText));
  const K = Buffer.from(ml_kem768.decapsulate(mlkemCipherText, sec.mlkemSecretKey));
  return { kek: combine(K, X, ecdhCipherText, sec.ecdhPublic), mlkemShare: K, ecdhShare: X };
}

/* =================================================================
 * 5. KEYS
 * ================================================================= */
const GOOD_HASH = new Set([8, 9, 10, 11, 12, 14]);        // SHA-2 / SHA-3 (RFC 9980 §7.2: no MD5, SHA-1, RIPEMD-160)
const SKEW = 2 * 24 * 3600e3;                              // clocks may run up to 2 days ahead (identity.js 1b)

function pubPart(pk) { return pk.body.subarray(0, PUB_LEN); }
function parsePub(body) {
  return { created: new Date(body.readUInt32BE(1) * 1000), ecdh: Buffer.from(body.subarray(6, 38)), mlkem: Buffer.from(body.subarray(38, PUB_LEN)) };
}
function hashForm(body) {
  return { writeForHash: () => Buffer.concat([Buffer.from([0x99, body.length >> 8, body.length & 0xff]), body]) };
}

/**
 * Checks one algorithm-35 subkey's signatures against the primary key
 * (an OpenPGP.js key). Returns { fp, keyId, created, ecdh, mlkem, pubBody, sigs } or null
 * (no valid binding signature, revoked, expired, not for encryption, or a v6 primary).
 */
async function checkSubkey(key, group, date = new Date()) {
  if (!key || key.keyPacket.version !== 4) return null;
  const body = pubPart(group.packet);
  const bind = hashForm(body);
  const now = date.getTime();
  let best = null, revoked = false;
  const good = [];
  for (const s of group.sigs) {
    const sig = new openpgp.SignaturePacket();
    try { sig.read(s.body); } catch { continue; }
    if (sig.version !== 4 || !GOOD_HASH.has(sig.hashAlgorithm)) continue;
    if (sig.signatureType !== openpgp.enums.signature.subkeyBinding && sig.signatureType !== openpgp.enums.signature.subkeyRevocation) continue;
    const at = new Date(Math.min(Math.max(now, sig.created ? sig.created.getTime() : now), now + SKEW));
    try { await sig.verify(key.keyPacket, sig.signatureType, { key: key.keyPacket, bind }, at, false, openpgp.config); }
    catch { continue; }
    if (sig.signatureType === openpgp.enums.signature.subkeyRevocation) { revoked = true; continue; }
    const flags = sig.keyFlags && sig.keyFlags[0];
    if (!(flags & (openpgp.enums.keyFlags.encryptCommunication | openpgp.enums.keyFlags.encryptStorage))) continue;
    good.push(s);
    if (!best || sig.created > best.created) best = sig;
  }
  if (revoked || !best) return null;
  const pub = parsePub(body);
  if (best.keyExpirationTime && !best.keyNeverExpires && pub.created.getTime() + best.keyExpirationTime * 1000 <= now) return null;
  const fp = fpV4(body);
  return { fp, keyId: fp.slice(-16), created: pub.created, ecdh: pub.ecdh, mlkem: pub.mlkem, pubBody: Buffer.from(body), sigs: good.map(s => Buffer.from(s.body)) };
}

/** A contact's verified algorithm-35 subkeys, newest first. key: their OpenPGP.js key; source: the armored/binary key it came from. */
const theirCache = new Map();
async function theirSubkeys(key, source, date = new Date()) {
  const mode = backend();
  if (mode === 'off') return [];
  if (mode === 'native') {
    const out = [];
    for (const sk of key.subkeys) {
      if (sk.keyPacket.algorithm !== ALG) continue;
      try { await sk.verify(date); out.push({ fp: sk.getFingerprint().toUpperCase(), keyId: sk.getKeyID().toHex().toUpperCase(), created: sk.getCreationTime(), native: true }); } catch { /* not valid */ }
    }
    return out.sort((a, b) => b.created - a.created);
  }
  const ck = typeof source === 'string' ? key.getFingerprint() + '|' + source : null;
  if (ck && theirCache.has(ck)) return theirCache.get(ck);
  try { await key.verifyPrimaryKey(date); } catch { return []; }
  const { pq } = splitKey(readPackets(await binaryOf(source)));
  const out = [];
  for (const g of pq) { const s = await checkSubkey(key, g, date); if (s && !out.some(x => x.fp === s.fp)) out.push(s); }
  out.sort((a, b) => b.created - a.created);
  if (ck) { if (theirCache.size > 500) theirCache.clear(); theirCache.set(ck, out); }
  return out;
}

/**
 * Your own algorithm-35 subkeys, unlocked: privKey is your decrypted OpenPGP.js
 * key, armoredPrivate the stored text (OpenPGP.js dropped these subkeys from privKey).
 */
async function ownSubkeys(privKey, armoredPrivate, passphrase, date = new Date()) {
  const mode = backend();
  if (mode === 'off') return [];
  if (mode === 'native') return theirSubkeys(privKey, armoredPrivate, date);
  const { pq } = splitKey(readPackets(await binaryOf(armoredPrivate)));
  const out = [];
  for (const g of pq) {
    if (g.packet.tag !== TAG.SECRET_SUBKEY) continue;
    const s = await checkSubkey(privKey, g, date);
    if (!s || out.some(x => x.fp === s.fp)) continue;
    let m;
    try { m = unlockSecret(g.packet.body.subarray(PUB_LEN), passphrase, 32 + 64); }
    catch (e) { console.error('post-quantum subkey ' + s.fp.slice(-8) + ': ' + e.message); continue; }
    const ecdhSecret = m.subarray(0, 32), seed = m.subarray(32, 96);
    const kp = ml_kem768.keygen(seed);
    // the secret must belong to the public key that was signed
    if (!Buffer.from(x25519.getPublicKey(ecdhSecret)).equals(s.ecdh) || !Buffer.from(kp.publicKey).equals(s.mlkem)) { console.error('post-quantum subkey ' + s.fp.slice(-8) + ': secret does not match'); continue; }
    out.push({ ...s, ecdhSecret: Buffer.from(ecdhSecret), ecdhPublic: s.ecdh, mlkemSecretKey: Buffer.from(kp.secretKey) });
  }
  return out.sort((a, b) => b.created - a.created);
}

/**
 * The public key to give others: OpenPGP.js's copy of the key plus the
 * verified algorithm-35 subkeys (with their signatures), armored.
 */
async function publicArmored(pubKey, subkeys) {
  if (backend() === 'native' || !subkeys || !subkeys.length) return pubKey.armor();
  const parts = [Buffer.from(pubKey.toPublic().write())];
  for (const s of subkeys) {
    if (!s.pubBody) continue;
    parts.push(writePacket(TAG.PUBLIC_SUBKEY, s.pubBody));
    for (const sig of s.sigs) parts.push(writePacket(TAG.SIG, sig));
  }
  return armorPublic(Buffer.concat(parts));
}

/** Short fingerprint of "which key, with which PQ subkeys" — contacts compare it to notice a new subkey. */
function keyState(fp, pqFps) {
  return crypto.createHash('sha256').update(String(fp || '').toUpperCase() + '|' + [...(pqFps || [])].map(x => String(x).toUpperCase()).sort().join(',')).digest('hex').slice(0, 16);
}

/**
 * Makes a new algorithm-35 subkey, signed by privKey (decrypted, v4), and
 * returns the stored private key with it added (locked with passphrase).
 */
async function addSubkey(armoredPrivate, privKey, passphrase, date) {
  if (!privKey || !privKey.isDecrypted()) throw new Error('Your key is locked');
  if (privKey.keyPacket.version !== 4) throw new Error('Post-quantum encryption is only added to v4 keys for now');
  const primaryAt = privKey.getCreationTime().getTime();
  // dated a day back (like new keys, identity.js): PCs whose clocks run behind accept it straight away
  const when = new Date(Math.floor(Math.max(primaryAt + 1000, (date || new Date()).getTime() - 24 * 3600e3) / 1000) * 1000);
  const ecdhSecret = crypto.randomBytes(32);
  const seed = crypto.randomBytes(64);                       // ML-KEM d ‖ z (RFC 9980 §4.3.2.2)
  const ecdhPub = Buffer.from(x25519.getPublicKey(ecdhSecret));
  const mlkemPub = Buffer.from(ml_kem768.keygen(seed).publicKey);
  const ts = Buffer.alloc(4); ts.writeUInt32BE(when.getTime() / 1000);
  const pubBody = Buffer.concat([Buffer.from([4]), ts, Buffer.from([ALG]), ecdhPub, mlkemPub]);

  const sig = new openpgp.SignaturePacket();
  sig.signatureType = openpgp.enums.signature.subkeyBinding;
  sig.publicKeyAlgorithm = privKey.keyPacket.algorithm;
  sig.hashAlgorithm = openpgp.enums.hash.sha512;
  sig.keyFlags = [openpgp.enums.keyFlags.encryptCommunication | openpgp.enums.keyFlags.encryptStorage];
  await sig.sign(privKey.keyPacket, { key: privKey.keyPacket, bind: hashForm(pubBody) }, when, false, openpgp.config);
  const sigBody = Buffer.from(sig.write());

  const secretBody = Buffer.concat([pubBody, lockSecret(Buffer.concat([ecdhSecret, seed]), passphrase)]);
  const bin = await binaryOf(armoredPrivate);
  return armorPrivate(Buffer.concat([bin, writePacket(TAG.SECRET_SUBKEY, secretBody), writePacket(TAG.SIG, sigBody)]));
}

/**
 * Your other device made a post-quantum subkey too (or first): adds the
 * subkeys from incomingArmored (same primary key) that aren't in
 * ourArmored, after checking their signatures and that your passphrase
 * opens them. Returns the merged private key, or null if nothing was new.
 */
async function mergePrivate(ourArmored, incomingArmored, privKey, passphrase, date = new Date()) {
  let theirs;
  try { theirs = await openpgp.readPrivateKey({ armoredKey: String(incomingArmored) }); } catch { throw new Error('Not a private key'); }
  if (theirs.getFingerprint() !== privKey.getFingerprint()) throw new Error('A different key');
  const have = new Set((await ownSubkeys(privKey, ourArmored, passphrase, date)).map(s => s.fp));
  const { pq } = splitKey(readPackets(await binaryOf(incomingArmored)));
  const add = [];
  for (const g of pq) {
    if (g.packet.tag !== TAG.SECRET_SUBKEY) continue;
    const s = await checkSubkey(privKey, g, date);
    if (!s || have.has(s.fp)) continue;
    try { unlockSecret(g.packet.body.subarray(PUB_LEN), passphrase, 96); } catch { continue; }
    have.add(s.fp);
    add.push(writePacket(TAG.SECRET_SUBKEY, g.packet.body), ...g.sigs.map(x => writePacket(TAG.SIG, x.body)));
  }
  if (!add.length) return null;
  return armorPrivate(Buffer.concat([await binaryOf(ourArmored), ...add]));
}

/* =================================================================
 * 6. MESSAGES
 * ================================================================= */
/**
 * Signs and encrypts `message` (an OpenPGP.js message) to ONE algorithm-35
 * subkey. OpenPGP.js makes the signed, encrypted data with a session key we
 * choose (and a throwaway password packet, removed again); we put an RFC 9980
 * v3 session-key packet for the subkey in front. Returns the binary message.
 */
async function encrypt(sub, { message, signingKeys, date }) {
  const sessionKey = crypto.randomBytes(32);                 // AES-256 (RFC 9980 §7.1)
  const { ecdhCipherText, mlkemCipherText, kek } = encapsulate(sub);
  const C = keyWrap(kek, sessionKey);
  const pkesk = Buffer.concat([
    Buffer.from([3]), Buffer.from(sub.keyId, 'hex'), Buffer.from([ALG]),
    ecdhCipherText, mlkemCipherText, Buffer.from([1 + C.length, 9]), C
  ]);
  const bin = Buffer.from(await openpgp.encrypt({
    message, signingKeys, date, format: 'binary',
    passwords: [crypto.randomBytes(24).toString('hex')],
    sessionKey: { data: sessionKey, algorithm: 'aes256' },
    config: { aeadProtect: false }                          // SEIPD v1: what v4 keys use (RFC 9980 A.2.3)
  }));
  const lead = readPackets(bin, true);
  const data = lead.find(p => p.data);
  if (!data || lead.some(p => p.tag === TAG.PKESK)) throw new Error('Unexpected message layout');
  return Buffer.concat([writePacket(TAG.PKESK, pkesk), bin.subarray(data.start)]);
}

/**
 * Finds the session key of a binary message using your algorithm-35
 * subkeys (from ownSubkeys). Returns { sessionKey: { data, algorithm }, pq: true },
 * { pq: true, missing: true } if it is for a PQ subkey you don't have, or null
 * if the message has no algorithm-35 session-key packet.
 */
function sessionKeyFor(bin, mine, debug) {
  let lead;
  try { lead = readPackets(Buffer.from(bin), true); } catch { return null; }
  let seen = false;
  for (const p of lead) {
    if (p.tag !== TAG.PKESK || !p.body) continue;
    const r = parsePkesk(p.body);
    if (!r) continue;
    seen = true;
    const cands = (mine || []).filter(s => !s.native && (r.anyKey || (r.keyId && r.keyId === s.keyId) || (r.fp && r.fp === s.fp)));
    for (const s of cands) {
      try {
        const d = decapsulate(s, r.ecdhCipherText, r.mlkemCipherText);
        const key = keyUnwrap(d.kek, r.wrapped);
        if (r.sym !== null) {
          const alg = AES[r.sym];
          if (!alg || alg[1] !== key.length) continue;          // §4.3.1: length must match the algorithm
          if (debug) Object.assign(debug, d, { sessionKey: key });
          return { sessionKey: { data: new Uint8Array(key), algorithm: alg[2] }, pq: true };
        }
        if (debug) Object.assign(debug, d, { sessionKey: key });
        return { sessionKey: { data: new Uint8Array(key), algorithm: null }, pq: true };   // v6 session-key packet (SEIPD v2 says the cipher)
      } catch { /* not ours / damaged */ }
    }
  }
  return seen ? { pq: true, missing: true } : null;
}

/** An algorithm-35 session-key packet (v3 or v6) → its fields, or null. */
function parsePkesk(b) {
  let p = 0;
  const ver = b[p++];
  let keyId = null, fp = null, anyKey = false;
  if (ver === 3) {
    keyId = b.subarray(1, 9).toString('hex').toUpperCase(); p = 9;
    anyKey = /^0+$/.test(keyId);
  } else if (ver === 6) {
    const n = b[p++];
    if (n === 0) anyKey = true;
    else if (b[p] === 4 && n === 21) fp = b.subarray(p + 1, p + n).toString('hex').toUpperCase();
    p += n;
  } else return null;
  if (b[p++] !== ALG) return null;
  if (b.length < p + 32 + 1088 + 1) return null;
  const ecdhCipherText = b.subarray(p, p + 32); p += 32;
  const mlkemCipherText = b.subarray(p, p + 1088); p += 1088;
  const n = b[p++];
  if (p + n !== b.length) return null;
  let sym = null;
  if (ver === 3) sym = b[p++];
  return { ver, keyId, fp, anyKey, ecdhCipherText, mlkemCipherText, sym, wrapped: b.subarray(p) };
}

module.exports = {
  ALG, NAME, backend, nativeSupport,
  theirSubkeys, ownSubkeys, publicArmored, keyState, addSubkey, mergePrivate,
  encrypt, sessionKeyFor,
  _internal: { readPackets, writePacket, splitKey, combine, encapsulate, decapsulate, keyWrap, keyUnwrap, s2k, lockSecret, unlockSecret, cfb, fpV4, parsePkesk, checkSubkey }
};
