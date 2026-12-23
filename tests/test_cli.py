import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from feal import transform


class CliTests(TestCase):
    def setUp(self) -> None:
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def cli(self, command: str, *names: str, code: int = 0) -> str:
        paths = [self.root / name for name in names]
        result = subprocess.run(
            [sys.executable, "-m", "feal", command, *paths],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stderr if code else result.stdout

    def test_cli(self) -> None:
        source = self.root / "текст 1"
        source.write_bytes(b"abc")
        self.cli("keygen", "key")
        key = (self.root / "key").read_bytes()
        self.assertEqual(len(key), 32)
        self.cli("keygen", "key", code=1)
        self.assertEqual((self.root / "key").read_bytes(), key)
        self.cli("enc", "key", source.name, "enc")
        self.cli("dec", "key", "enc", "back")
        self.assertEqual((self.root / "back").read_bytes(), b"abc")
        self.assertEqual(self.cli("hash", "back").strip(), "f75a36d215f4ebba")

    def test_corrupt_file(self) -> None:
        key = bytes(range(32))
        (self.root / "key").write_bytes(key)
        original = transform(b"abc", key)
        for pos in (0, 8, -1):
            with self.subTest(pos=pos):
                data = bytearray(original)
                data[pos] ^= 1
                (self.root / "enc").write_bytes(data)
                self.assertIn(
                    "целостности", self.cli("dec", "key", "enc", "out", code=1)
                )
                self.assertFalse((self.root / "out").exists())

    def test_errors(self) -> None:
        self.cli("enc", code=2)
        self.cli("hash", "missing", code=1)
