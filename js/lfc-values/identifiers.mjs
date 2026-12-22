import { randomUUID } from "node:crypto";
import { ValueContractError } from "./errors.mjs";

const pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export function parseId(value) {
  if (typeof value !== "string" || value.length !== 36 || !pattern.test(value)) {
    throw new ValueContractError("INVALID_ID", "Expected lowercase canonical UUIDv4.");
  }
  return value;
}
export function newId() {
  return parseId(randomUUID());
}
