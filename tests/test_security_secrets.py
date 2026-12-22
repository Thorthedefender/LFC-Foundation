import json
import os
from pathlib import Path
import pickle
import tempfile
import unittest

from lfc_foundation.security import SecretValue, SecretRef, EnvironmentSecrets, FileSecrets, SecretResolver, SecurityError


class SecretTests(unittest.TestCase):
    def test_allowlisted_environment_and_redaction(self):
        provider=EnvironmentSecrets({"LFC_ALLOWED"},environment={"LFC_ALLOWED":"FAKE-SECRET","LFC_OTHER":"OTHER-PRIVATE"})
        value=SecretResolver(environment=provider).resolve(SecretRef.parse("env:LFC_ALLOWED"))
        self.assertEqual(value.reveal_text(),"FAKE-SECRET")
        self.assertEqual(value.reveal_bytes(),b"FAKE-SECRET")
        self.assertNotIn("FAKE-SECRET",str(value));self.assertNotIn("FAKE-SECRET",repr(value));self.assertNotIn("FAKE-SECRET",f"{value}")
        with self.assertRaises(TypeError):pickle.dumps(value)
        with self.assertRaises(TypeError):json.dumps(value)
        with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("env:LFC_OTHER"))

    def test_invalid_references_and_values(self):
        for raw in ("env:PATH","env:LFC_lower","file:../../private","file:/absolute","file:link/../x","file:a\\b","plain"):
            with self.subTest(ref=raw):
                with self.assertRaises(SecurityError):SecretRef.parse(raw)
        ref=SecretRef.parse("env:LFC_TEST")
        with self.assertRaises(AttributeError):ref.name="LFC_OTHER"
        for data in (b"",b"x"*16385,"text"):
            with self.assertRaises(SecurityError):SecretValue(data)
        with self.assertRaises(SecurityError):SecretValue(b"\xff").reveal_text()
        with self.assertRaises(SecurityError):EnvironmentSecrets({"LFC_ALLOWED"},environment={}).resolve(SecretRef.parse("env:LFC_ALLOWED"))

    def test_resolver_no_fallback(self):
        provider=EnvironmentSecrets({"LFC_ALLOWED"},environment={"LFC_ALLOWED":"fake"})
        with self.assertRaises(SecurityError):SecretResolver(environment=provider).resolve(SecretRef.parse("file:value"))

    @unittest.skipUnless(os.name=="posix" and hasattr(os,"O_NOFOLLOW"),"POSIX file permissions required")
    def test_file_owner_only_and_traversal(self):
        with tempfile.TemporaryDirectory(prefix="lfc-secret-") as d:
            root=Path(d);root.chmod(0o700)
            sub=root/"nested";sub.mkdir(mode=0o700)
            value=sub/"value";value.write_bytes(b"SYNTHETIC-SECRET\n");value.chmod(0o600)
            provider=FileSecrets(root,{"nested/value","link","nested/link","fifo","large"})
            secret=provider.resolve(SecretRef.parse("file:nested/value"))
            self.assertEqual(secret.reveal_bytes(),b"SYNTHETIC-SECRET\n")
            self.assertNotIn("SYNTHETIC-SECRET",repr(secret))
            with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:unallowed"))
            value.chmod(0o640)
            with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:nested/value"))
            value.chmod(0o600)
            (root/"link").symlink_to(value);(sub/"link").symlink_to(value)
            for label in ("link","nested/link"):
                with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:"+label))
            os.mkfifo(root/"fifo",0o600)
            with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:fifo"))
            large=root/"large";large.write_bytes(b"x"*16385);large.chmod(0o600)
            with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:large"))
            sub.chmod(0o770)
            with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:nested/value"))
            sub.chmod(0o700);root.chmod(0o777)
            with self.assertRaises(SecurityError):provider.resolve(SecretRef.parse("file:nested/value"))
            root.chmod(0o700)
