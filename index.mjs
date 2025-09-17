import crypto from 'crypto';
import { createRequire } from 'module';
import assert from 'assert';

const require = createRequire(import.meta.url);
const secp = require('secp256k1');

// ==========================================================
//  Key utilities
// ==========================================================
export function genPrivateKey() {
  return crypto.randomBytes(32); // 32-byte random private key
}

export function getPublicKey(priv, compressed = true) {
  return secp.publicKeyCreate(Buffer.from(priv), compressed);
}

// ==========================================================
//  Bitcoin Signed Message (magicHash)
// ==========================================================
const MAGIC_BYTES = Buffer.from('Bitcoin Signed Message:\n');

function varintBufNum(n) {
  let buf;
  if (n < 253) {
    buf = Buffer.alloc(1);
    buf.writeUInt8(n, 0);
  } else if (n < 0x10000) {
    buf = Buffer.alloc(3);
    buf.writeUInt8(253, 0);
    buf.writeUInt16LE(n, 1);
  } else if (n < 0x100000000) {
    buf = Buffer.alloc(5);
    buf.writeUInt8(254, 0);
    buf.writeUInt32LE(n, 1);
  } else {
    buf = Buffer.alloc(9);
    buf.writeUInt8(255, 0);
    buf.writeInt32LE(n & -1, 1);
    buf.writeUInt32LE(Math.floor(n / 0x100000000), 5);
  }
  return buf;
}

export function magicHash(message) {
  const messageBuffer = Buffer.from(message, 'utf8');
  const buf = Buffer.concat([
    varintBufNum(MAGIC_BYTES.length),
    MAGIC_BYTES,
    varintBufNum(messageBuffer.length),
    messageBuffer,
  ]);
  const h1 = crypto.createHash('sha256').update(buf).digest();
  const h2 = crypto.createHash('sha256').update(h1).digest();
  return Uint8Array.from(h2);
}

// ==========================================================
//  TAP hash
// ==========================================================
export function tapHash(message) {
  const h = crypto.createHash('sha256').update(message).digest();
  return Uint8Array.from(h);
}

// ==========================================================
//  Signatures (compact format, base64)
// ==========================================================
export function toCompact(recid, signature64, compressed = true) {
  let val = recid + 27 + 4;
  if (!compressed) val -= 4;
  return Buffer.concat([Uint8Array.of(val), Buffer.from(signature64)]);
}

export function parseCompactBase64(base64) {
  const buf = Buffer.from(base64, 'base64');
  if (buf.length !== 65) throw new Error('invalid compact sig');
  const header = buf[0];
  const recid = (header - 27) & 3;
  const compressed = ((header - 27) & 4) !== 0;
  return { recid, compressed, sig64: buf.slice(1) };
}

export function signToCompactBase64(msgHash, priv) {
  const { signature, recid } = secp.ecdsaSign(Buffer.from(msgHash), Buffer.from(priv));
  return toCompact(recid ?? 0, signature, true).toString('base64');
}

export function verifyCompactBase64OnHash(compactBase64, msgHash, pub) {
  const parsed = parseCompactBase64(compactBase64);
  try {
    return secp.ecdsaVerify(parsed.sig64, Buffer.from(msgHash), Buffer.from(pub));
  } catch {
    return false;
  }
}

export function recoverPublicKeyFromCompact(compactBase64, msgHash) {
  const parsed = parseCompactBase64(compactBase64);
  const pub = secp.ecdsaRecover(
    parsed.sig64,
    parsed.recid,
    Buffer.from(msgHash),
    parsed.compressed
  );
  return Buffer.from(pub);
}

// ==========================================================
//  Demo
// ==========================================================
(async function main() {
  console.log('--- demo: wallet (magicHash) sig vs TAP hash ---');

  const priv = genPrivateKey();
  const pub = getPublicKey(priv, true);

  const salt = "" + Math.random();
  const message = JSON.stringify({ op: 'redeem', items: [{ tick: 'gib', amt: 100 }] }) + salt;

  // hash and sign
  const mHash = magicHash(message);
  const compactWallet = signToCompactBase64(mHash, priv);

  const tHash = tapHash(message);
  const compactTap = signToCompactBase64(tHash, priv);

  // WALLET sig
  console.log('\n===== WALLET (magicHash) SIGNATURE =====');
  console.log('compact (base64):', compactWallet);
  const parsedWallet = parseCompactBase64(compactWallet);
  console.log('- r:', parsedWallet.sig64.slice(0, 32).toString('hex'));
  console.log('- s:', parsedWallet.sig64.slice(32).toString('hex'));
  console.log('- v:', parsedWallet.recid);

  console.log('- verify on MAGIC hash (true):',
    verifyCompactBase64OnHash(compactWallet, mHash, pub));
  console.log('- verify on TAP hash   (false):',
    verifyCompactBase64OnHash(compactWallet, tHash, pub));

  // TAP sig
  console.log('\n===== TAP (tapHash) SIGNATURE =====');
  console.log('compact (base64):', compactTap);
  const parsedTap = parseCompactBase64(compactTap);
  console.log('- r:', parsedTap.sig64.slice(0, 32).toString('hex'));
  console.log('- s:', parsedTap.sig64.slice(32).toString('hex'));
  console.log('- v:', parsedTap.recid);

  console.log('- verify on TAP hash (true):',
    verifyCompactBase64OnHash(compactTap, tHash, pub));

  // Assertions
  assert.ok(!verifyCompactBase64OnHash(compactWallet, tHash, pub), 
    'wallet signature unexpectedly verified on TAP hash');
  assert.ok(verifyCompactBase64OnHash(compactTap, tHash, pub),
    'TAP signature did not verify on TAP hash');

  console.log('\n--- digests ---');
  console.log('magicHash(hex):', Buffer.from(mHash).toString('hex'));
  console.log('tapHash(hex):', Buffer.from(tHash).toString('hex'));
})();
