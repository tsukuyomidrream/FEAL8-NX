import hmac
from unittest import TestCase

from feal.hashing import DaviesMeyer, dm, mac


class HashTests(TestCase):
    def test_legacy(self) -> None:
        """Результаты исходной версии ab4b211."""
        for data, digest, tag in (
            (b"", "55344aeb556d194d", "ce5120f088555a46"),
            (b"abc", "f75a36d215f4ebba", "dca7320e19ff7040"),
            (bytes(range(16)), "d2e5a46702d4eadc", "9bdc14c9353c90d4"),
        ):
            with self.subTest(data=data):
                self.assertEqual(dm(data).hex(), digest)
                self.assertEqual(mac(bytes(range(16)), data).hex(), tag)

    def test_chunks(self) -> None:
        data = bytes(range(100))
        for size in (1, 7, 8, 15, 16, 17, 64):
            with self.subTest(size=size):
                h = DaviesMeyer()
                for pos in range(0, len(data), size):
                    h.update(data[pos : pos + size])
                    self.assertEqual(h.digest(), dm(data[: pos + size]))

    def test_standard_library_hmac(self) -> None:
        class Digest(DaviesMeyer):
            block_size = 16
            digest_size = 8

        key = bytes(range(16))
        data = bytes(range(100))
        expected = hmac.digest(key, data, Digest)  # type: ignore[arg-type]
        self.assertEqual(mac(key, data), expected)
