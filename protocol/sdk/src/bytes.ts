import { keccak_256 } from "../vendor/hashes/sha3.js";

export type Hex = `0x${string}`;

export function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(b: Uint8Array): Hex {
  let s = "0x";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s as Hex;
}

export function keccak(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

export function keccakHex(data: Uint8Array): Hex {
  return bytesToHex(keccak(data));
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function concat(parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** 32-byte big-endian word, matching abi.encode for uint256 / bytes32 / address / uint64. */
export function word(v: bigint | number | string): Uint8Array {
  let n: bigint;
  if (typeof v === "string") {
    const b = hexToBytes(v);
    if (b.length > 32) throw new Error("word too long");
    n = 0n;
    for (const x of b) n = (n << 8n) | BigInt(x);
    // addresses are 20 bytes and are left-padded, same as shorter hex
  } else {
    n = BigInt(v);
  }
  if (n < 0n || n >= 1n << 256n) throw new Error("word out of range");
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/** keccak256(abi.encode(words...)) where every argument is a 32-byte word. */
export function hashWords(words: (bigint | number | string)[]): Hex {
  return keccakHex(concat(words.map(word)));
}

export function domain(tag: string): Hex {
  return keccakHex(utf8(tag));
}

export function randomSalt(): Hex {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}

export function assertHex32(x: string, name = "value"): asserts x is Hex {
  if (!/^0x[0-9a-fA-F]{64}$/.test(x)) throw new Error(`${name} must be bytes32`);
}

export function assertAddress(x: string, name = "address"): void {
  if (!/^0x[0-9a-fA-F]{40}$/.test(x)) throw new Error(`${name} must be an address`);
}
