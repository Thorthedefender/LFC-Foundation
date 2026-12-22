/** Safe contract failure; no raw input. */
export class ValueContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ValueContractError";
    this.code = code;
  }
}
