"""Verify the value library imports from a packaged zip application."""
import sys

if len(sys.argv) != 2:
    raise SystemExit("Expected the built package path.")
sys.path.insert(0, sys.argv[1])

from lfc_foundation.values import Money, encode_canonical  # noqa: E402

expected = b'{"amount_minor":123,"currency":"USD"}'
if encode_canonical(Money(123, "USD").to_wire()) != expected:
    raise SystemExit("Packaged value contract failed.")
print("Packaged value contract passed.")
