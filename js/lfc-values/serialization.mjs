import { Buffer } from "node:buffer";
import { ValueContractError } from "./errors.mjs";
export const MAX_BYTES = 256 * 1024;
const MAX_STRING_BYTES = 16 * 1024, MAX_KEY_BYTES = 256, MAX_DEPTH = 32, MAX_NODES = 10000;
const fail = () => new ValueContractError("INVALID_CANONICAL_JSON", "Invalid canonical JSON value or bound.");

function checkText(value, max) {
  // UTF-16 surrogates must be paired before conversion to UTF-8.
  for (let i = 0; i < value.length; i++) {
    const u = value.charCodeAt(i);
    if (u >= 0xD800 && u <= 0xDBFF) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xDC00 && next <= 0xDFFF)) throw fail();
    } else if (u >= 0xDC00 && u <= 0xDFFF) throw fail();
  }
  if (Buffer.byteLength(value, "utf8") > max) throw fail();
}

function charge(count, amount) {
  count.bytes += amount;
  if (count.bytes > MAX_BYTES) throw fail();
}
function scalar(value, count) {
  const s = JSON.stringify(value);
  charge(count, Buffer.byteLength(s, 'utf8'));
  return s;
}
function serialize(value, depth, count) {
  if (++count.nodes > MAX_NODES || depth > MAX_DEPTH) throw fail();
  if (value === null || typeof value === "boolean") return scalar(value, count);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) throw fail();
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    checkText(value, MAX_STRING_BYTES);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (value.length > MAX_NODES || Object.keys(value).length !== value.length || Object.getOwnPropertySymbols(value).length) throw fail();
    charge(count, 2 + Math.max(0, value.length - 1));
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      const desc = Object.getOwnPropertyDescriptor(value, String(i));
      if (!desc || !Object.hasOwn(desc, "value")) throw fail();
      parts.push(serialize(desc.value, depth + 1, count));
    }
    return "[" + parts.join(",") + "]";
  }
  if (typeof value === "object" && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    if (Object.getOwnPropertySymbols(value).length) throw fail();
    const keys = Object.keys(value);
    if (keys.length > MAX_NODES) throw fail();
    for (const key of keys) checkText(key, MAX_KEY_BYTES);
    keys.sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));
    charge(count, 2 + Math.max(0, keys.length - 1) + keys.length);
    const parts = keys.map(key => {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc || !Object.hasOwn(desc, "value")) throw fail();
      return scalar(key, count) + ":" + serialize(desc.value, depth + 1, count);
    });
    return "{" + parts.join(",") + "}";
  }
  throw fail();
}

export function encodeCanonical(value) {
  const encoded = Buffer.from(serialize(value, 0, {nodes: 0, bytes: 0}), "utf8");
  if (encoded.length > MAX_BYTES) throw fail();
  return encoded;
}

export function decodeCanonical(raw) {
  if (!(raw instanceof Uint8Array) || raw.byteLength > MAX_BYTES) throw fail();
  try {
    const text = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true}).decode(raw);
    const value = JSON.parse(text);
    // Re-encoding and exact byte equality reject duplicate keys, noncanonical number
    // spellings, whitespace, order differences, and unpaired Unicode surrogates.
    if (!encodeCanonical(value).equals(Buffer.from(raw))) throw fail();
    return value;
  } catch {
    throw fail();
  }
}
