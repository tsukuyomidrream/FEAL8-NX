from io import BytesIO
from unittest import TestCase

from feal import FEAL
from feal.modes import decrypt, encrypt


class ModeTests(TestCase):
    def test_boundaries(self) -> None:
        cipher = FEAL(bytes(16))
        iv = bytes(range(8))
        for n in (0, 1, 7, 8, 9, 15, 16, 17):
            with self.subTest(size=n):
                data = bytes(range(n))
                body = b"".join(encrypt(BytesIO(data), cipher, iv))
                self.assertEqual(len(body), (n // 8 + 1) * 8)
                self.assertEqual(b"".join(decrypt(BytesIO(body), cipher, iv)), data)

    def test_invalid_padding(self) -> None:
        cipher = FEAL(bytes(16))
        with self.assertRaisesRegex(ValueError, "дополнения"):
            list(decrypt(BytesIO(cipher.block(bytes(8))), cipher, bytes(8)))
