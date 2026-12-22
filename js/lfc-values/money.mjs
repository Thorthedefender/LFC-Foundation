import { ValueContractError } from "./errors.mjs";
export const MAX_MINOR = Number.MAX_SAFE_INTEGER;
export class Money {
  constructor(amountMinor, currency) {
    if (!Number.isSafeInteger(amountMinor) || Object.is(amountMinor, -0)) {
      throw new ValueContractError("INVALID_AMOUNT", "Expected exact bounded integer minor units.");
    }
    if (currency !== "USD") throw new ValueContractError("UNSUPPORTED_CURRENCY", "Currency not supported by this contract.");
    this.amountMinor = amountMinor;
    this.currency = currency;
    Object.freeze(this);
  }
  static fromWire(value) {
    if (value === null || typeof value !== "object" ||
        (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) ||
        Reflect.ownKeys(value).length !== 2 || !Object.hasOwn(value, "amount_minor") || !Object.hasOwn(value, "currency")) {
      throw new ValueContractError("INVALID_MONEY", "Expected exactly amount_minor and currency.");
    }
    const amount = Object.getOwnPropertyDescriptor(value, "amount_minor");
    const currency = Object.getOwnPropertyDescriptor(value, "currency");
    if (!amount || !currency || !Object.hasOwn(amount,"value") || !Object.hasOwn(currency,"value"))
      throw new ValueContractError("INVALID_MONEY", "Expected plain data fields.");
    return new Money(amount.value, currency.value);
  }
  toWire() { return { amount_minor: this.amountMinor, currency: this.currency }; }
  sameCurrency(other) {
    if (!(other instanceof Money) || other.currency !== this.currency) {
      throw new ValueContractError("CURRENCY_MISMATCH", "Money operations require matching currency.");
    }
    return other;
  }
  add(other) {
    const n = BigInt(this.amountMinor) + BigInt(this.sameCurrency(other).amountMinor);
    if (n > BigInt(MAX_MINOR) || n < -BigInt(MAX_MINOR)) throw new ValueContractError("INVALID_AMOUNT", "Amount exceeds safe range.");
    return new Money(Number(n), this.currency);
  }
  subtract(other) {
    const n = BigInt(this.amountMinor) - BigInt(this.sameCurrency(other).amountMinor);
    if (n > BigInt(MAX_MINOR) || n < -BigInt(MAX_MINOR)) throw new ValueContractError("INVALID_AMOUNT", "Amount exceeds safe range.");
    return new Money(Number(n), this.currency);
  }
}
