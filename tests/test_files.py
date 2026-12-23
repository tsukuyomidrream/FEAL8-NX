from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from feal import dm, transform
from feal.files import hash_file, transform_file

KEY = bytes(range(32))
LEGACY = bytes.fromhex(
    "00010203040506070461379ee51f618f932081386c2eae0a5f8493efcec311f902c232eadf7dbbde"
)


class FileTests(TestCase):
    def test_compatibility(self) -> None:
        data = bytes(range(16))
        self.assertEqual(transform(LEGACY, KEY, True), data)
        with patch("feal.files.secrets.token_bytes", return_value=bytes(range(8))):
            self.assertEqual(transform(data, KEY), LEGACY)

    def test_truncated(self) -> None:
        for size in (0, 7, 8, 16, 23, 24, 31, 32, 39):
            with (
                self.subTest(size=size),
                self.assertRaisesRegex(ValueError, "целостности"),
            ):
                transform(LEGACY[:size], KEY, True)

    def test_wrong_key(self) -> None:
        for key in (b"", bytes(31), bytes(33), bytes(32)):
            with self.subTest(size=len(key)), self.assertRaises(ValueError):
                transform(LEGACY, key, True)

    def test_large_file(self) -> None:
        with TemporaryDirectory() as folder:
            source, key, enc, back = (
                Path(folder) / name for name in ("source", "key", "enc", "back")
            )
            data = bytes(range(256)) * 257
            source.write_bytes(data)
            key.write_bytes(KEY)
            transform_file(source, enc, key)
            transform_file(enc, back, key, True)
            self.assertEqual(back.read_bytes(), data)
            self.assertEqual(hash_file(source), dm(data))
