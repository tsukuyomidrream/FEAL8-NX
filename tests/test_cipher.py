import random
from unittest import TestCase

from feal import FEAL

KEY = bytes.fromhex("0123456789abcdef")


class CipherTests(TestCase):
    def test_vectors(self) -> None:
        for key, rounds, expected in (
            (KEY, 8, "ceef2c86f2490752"),
            (KEY * 2, 8, "92beb65d0e9382fb"),
            (KEY * 2, 32, "9c9b54973df685f8"),
        ):
            with self.subTest(key=key, rounds=rounds):
                cipher = FEAL(key, rounds)
                self.assertEqual(cipher.block(bytes(8)).hex(), expected)
                self.assertEqual(cipher.block(bytes.fromhex(expected), True), bytes(8))

    def test_parameters(self) -> None:
        for size, rounds in ((7, 8), (9, 8), (17, 8), (8, 0), (16, 3)):
            with self.subTest(size=size, rounds=rounds), self.assertRaises(ValueError):
                FEAL(bytes(size), rounds)

    def test_block_size(self) -> None:
        with self.assertRaises(ValueError):
            FEAL(KEY).block(b"short")

    def test_round_trips(self) -> None:
        rng = random.Random(42)
        for size, rounds in ((8, 8), (16, 8), (16, 32)):
            with self.subTest(size=size, rounds=rounds):
                for _ in range(100):
                    cipher = FEAL(rng.randbytes(size), rounds)
                    block = rng.randbytes(8)
                    self.assertEqual(cipher.block(cipher.block(block), True), block)
