import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Buffer } from "node:buffer";
import { parseId, newId, parseTimestamp, formatTimestamp, Money, MAX_MINOR,
         encodeCanonical, decodeCanonical, ValueContractError } from "../../js/lfc-values/index.mjs";

const vectors=JSON.parse(readFileSync(new URL("../../fixtures/values-v1.json", import.meta.url),"utf8"));
test("shared ID vectors", () => {
  for(const v of vectors.ids.valid) assert.equal(parseId(v),v);
  for(const v of vectors.ids.invalid) assert.throws(()=>parseId(v),ValueContractError);
});
test("secure ID generator sample", () => {
  const ids=Array.from({length:1000},newId);
  assert.equal(new Set(ids).size,ids.length);
  for(const v of ids) assert.equal(parseId(v),v);
});
test("shared timestamp vectors", () => {
  for(const v of vectors.timestamps.valid) assert.equal(formatTimestamp(parseTimestamp(v)),v);
  for(const v of vectors.timestamps.invalid) assert.throws(()=>parseTimestamp(v),ValueContractError);
  assert.throws(()=>formatTimestamp(new Date(NaN)),ValueContractError);
});
test("shared money vectors", () => {
  for(const v of vectors.money.valid) assert.deepEqual(Money.fromWire(v).toWire(),v);
  for(const v of vectors.money.invalid) assert.throws(()=>Money.fromWire(v),ValueContractError);
  assert.throws(()=>new Money(-0,"USD"),ValueContractError);
});
test("exact money operations", () => {
  assert.deepEqual(new Money(2500,"USD").subtract(new Money(1000,"USD")),new Money(1500,"USD"));
  assert.deepEqual(new Money(1,"USD").add(new Money(-1,"USD")),new Money(0,"USD"));
  for(const call of [()=>new Money(MAX_MINOR,"USD").add(new Money(1,"USD")),
    ()=>new Money(-MAX_MINOR,"USD").subtract(new Money(1,"USD")),
    ()=>new Money(1,"USD").add({amountMinor:1,currency:"USD"})]) assert.throws(call,ValueContractError);
  const accessor={get amount_minor(){throw new Error("getter must not run")},currency:"USD"};
  assert.throws(()=>Money.fromWire(accessor),ValueContractError);
});
test("shared canonical wire vectors", () => {
  for(const v of vectors.canonical.valid) {
    const wire=Buffer.from(v.wire,"utf8");
    assert.deepEqual(encodeCanonical(v.value),wire);
    assert.deepEqual(decodeCanonical(wire),v.value);
  }
  for(const wire of vectors.canonical.invalid_wire) assert.throws(()=>decodeCanonical(Buffer.from(wire,"utf8")),ValueContractError);
});
test("reject malformed, unsafe, sparse, huge and cyclic values",()=>{
  let deep=null;for(let i=0;i<34;i++)deep=[deep];
  const cycle=[];cycle.push(cycle);
  const getter={get x(){throw new Error("getter must not run")}};
  for(const v of [1.5,NaN,Infinity,-0,1n,undefined,new Date(),"\ud800","x".repeat(16385),
    {["x".repeat(257)]:1},Number.MAX_SAFE_INTEGER+1,deep,cycle,Array(3),Array(10001).fill(0),
    Array(17).fill("x".repeat(16384)),getter]) assert.throws(()=>encodeCanonical(v),ValueContractError);
  for(const raw of [Buffer.from([255]),Buffer.alloc(256*1024+1,32),"not bytes"]) assert.throws(()=>decodeCanonical(raw),ValueContractError);
});
