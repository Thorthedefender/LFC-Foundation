"""Exact signed minor-unit values. USD is the initial synthetic currency."""
from dataclasses import dataclass

from .errors import ValueContractError

MAX_MINOR = (1 << 53) - 1
CURRENCIES = frozenset({"USD"})


@dataclass(frozen=True)
class Money:
    amount_minor: int
    currency: str

    def __post_init__(self):
        if type(self.amount_minor) is not int or abs(self.amount_minor) > MAX_MINOR:
            raise ValueContractError("INVALID_AMOUNT", "Expected exact bounded integer minor units.")
        if type(self.currency) is not str or self.currency not in CURRENCIES:
            raise ValueContractError("UNSUPPORTED_CURRENCY", "Currency not supported by this contract.")

    @classmethod
    def from_wire(cls, value: object) -> "Money":
        if type(value) is not dict or set(value) != {"amount_minor", "currency"}:
            raise ValueContractError("INVALID_MONEY", "Expected exactly amount_minor and currency.")
        return cls(value["amount_minor"], value["currency"])

    def to_wire(self) -> dict:
        return {"amount_minor": self.amount_minor, "currency": self.currency}

    def _same_currency(self, other: object) -> "Money":
        if type(other) is not Money or other.currency != self.currency:
            raise ValueContractError("CURRENCY_MISMATCH", "Money operations require matching currency.")
        return other

    def add(self, other: object) -> "Money":
        return Money(self.amount_minor + self._same_currency(other).amount_minor, self.currency)

    def subtract(self, other: object) -> "Money":
        return Money(self.amount_minor - self._same_currency(other).amount_minor, self.currency)
