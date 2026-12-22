import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

from lfc_foundation.values import (
    Money, MAX_MINOR, ValueContractError, decode_canonical, encode_canonical, format_timestamp,
    new_id, parse_id, parse_timestamp,
)

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "values-v1.json").read_text(encoding="utf-8"))


class ValuesTests(unittest.TestCase):
    def test_id_vectors(self):
        for value in VECTORS["ids"]["valid"]:
            self.assertEqual(parse_id(value), value)
        for value in VECTORS["ids"]["invalid"]:
            with self.subTest(value=value):
                with self.assertRaises(ValueContractError):
                    parse_id(value)

    def test_generator(self):
        ids = [new_id() for _ in range(1000)]
        self.assertEqual(len(set(ids)), len(ids))
        for value in ids:
            self.assertEqual(parse_id(value), value)

    def test_timestamp_vectors(self):
        for value in VECTORS["timestamps"]["valid"]:
            self.assertEqual(format_timestamp(parse_timestamp(value)), value)
        for value in VECTORS["timestamps"]["invalid"]:
            with self.subTest(value=value):
                with self.assertRaises(ValueContractError):
                    parse_timestamp(value)

    def test_format_timezone_and_precision(self):
        dt = datetime(2026, 12, 22, 0, 40, tzinfo=timezone(timedelta(hours=-6)))
        self.assertEqual(format_timestamp(dt), "2026-12-22T06:40:00.000Z")
        for v in (datetime(2026, 1, 1), datetime(2026, 1, 1, microsecond=1, tzinfo=timezone.utc)):
            with self.assertRaises(ValueContractError):
                format_timestamp(v)

    def test_money_vectors(self):
        for value in VECTORS["money"]["valid"]:
            self.assertEqual(Money.from_wire(value).to_wire(), value)
        for value in VECTORS["money"]["invalid"]:
            with self.subTest(value=value):
                with self.assertRaises(ValueContractError):
                    Money.from_wire(value)

    def test_money_operations(self):
        self.assertEqual(Money(2500, "USD").subtract(Money(1000, "USD")), Money(1500, "USD"))
        self.assertEqual(Money(1, "USD").add(Money(-1, "USD")), Money(0, "USD"))
        for op in (lambda: Money(MAX_MINOR, "USD").add(Money(1, "USD")),
                   lambda: Money(-MAX_MINOR, "USD").subtract(Money(1, "USD")),
                   lambda: Money(1, "USD").add({"currency":"USD","amount_minor":1})):
            with self.assertRaises(ValueContractError):
                op()

    def test_canonical_vectors(self):
        for vector in VECTORS["canonical"]["valid"]:
            expected = vector["wire"].encode("utf-8")
            self.assertEqual(encode_canonical(vector["value"]), expected)
            self.assertEqual(decode_canonical(expected), vector["value"])
        for wire in VECTORS["canonical"]["invalid_wire"]:
            with self.subTest(wire=wire):
                with self.assertRaises(ValueContractError):
                    decode_canonical(wire.encode("utf-8"))

    def test_invalid_types_lengths_and_depth(self):
        deep = None
        for _ in range(34):
            deep = [deep]
        cycle = []
        cycle.append(cycle)
        for value in (1.0, float("nan"), {1:"numeric key"}, "\ud800", "x"*16385,
                      {"x"*257: 1}, 2**53, deep, cycle, [0]*10001, ["x"*16384]*17):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(ValueContractError):
                    encode_canonical(value)
        for raw in (b'\xff', b' ' * (256*1024+1), "not bytes"):
            with self.assertRaises(ValueContractError):
                decode_canonical(raw)
