"""CBC и дополнение PKCS#7 для восьмибайтных блоков FEAL."""

from collections.abc import Iterator
from typing import BinaryIO

from .cipher import FEAL, xor


def encrypt(source: BinaryIO, cipher: FEAL, prev: bytes) -> Iterator[bytes]:
    """После целого числа блоков добавляем полный блок дополнения."""
    while True:
        block = source.read(8)
        n = 8 - len(block)
        prev = cipher.block(xor(block + bytes([n]) * n, prev))
        yield prev
        if n:
            return


def decrypt(source: BinaryIO, cipher: FEAL, prev: bytes) -> Iterator[bytes]:
    """Снять дополнение только с последнего проверенного блока."""
    block = source.read(8)
    while True:
        plain = xor(cipher.block(block, True), prev)
        prev, block = block, source.read(8)
        if not block:
            n = plain[-1]
            if not 1 <= n <= 8 or plain[-n:] != bytes([n]) * n:
                raise ValueError("Ошибка дополнения")
            yield plain[:-n]
            return
        yield plain
