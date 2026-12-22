import { ValueContractError } from "./errors.mjs";
const pattern = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const fail = () => new ValueContractError("INVALID_TIMESTAMP", "Expected valid canonical UTC millisecond timestamp.");

export function parseTimestamp(value) {
  if (typeof value !== "string" || value.length !== 24 || !pattern.test(value) || value.startsWith("0000")) throw fail();
  const date = new Date(value);
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== value) throw fail();
  return date;
}
export function formatTimestamp(value) {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw fail();
  const result = value.toISOString();
  parseTimestamp(result);
  return result;
}
