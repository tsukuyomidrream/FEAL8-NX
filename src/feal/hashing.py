"""Потоковая сумма Дэвиса — Мейера и HMAC-DM учебного формата."""

from copy import copy
from struct import pack

from .cipher import FEAL, xor


class DaviesMeyer:
    """Сохраняет между вызовами только состояние и неполный блок."""

    def __init__(self) -> None:
        self.state = bytes(8)
        self.length = 0
        self.tail = b""

    def update(self, data: bytes) -> None:
        self.length += len(data)
        data = self.tail + data
        end = len(data) // 16 * 16
        for i in range(0, end, 16):
            self.state = xor(FEAL(data[i : i + 16]).block(self.state), self.state)
        self.tail = data[end:]

    def digest(self) -> bytes:
        """Дополнение включает длину исходного сообщения в битах."""

        final = copy(self)
        final.update(
            b"\x80" + bytes((7 - self.length) % 16) + pack(">Q", self.length * 8)
        )
        return final.state


def dm(data: bytes) -> bytes:
    h = DaviesMeyer()
    h.update(data)
    return h.digest()


class HmacDM:
    """HMAC с 16-байтной второй половиной файлового ключа."""

    def __init__(self, key: bytes) -> None:
        self.outer = xor(key, b"\x5c" * 16)
        self.inner = DaviesMeyer()
        self.inner.update(xor(key, b"\x36" * 16))

    def update(self, data: bytes) -> None:
        self.inner.update(data)

    def digest(self) -> bytes:
        return dm(self.outer + self.inner.digest())


def mac(key: bytes, data: bytes) -> bytes:
    h = HmacDM(key)
    h.update(data)
    return h.digest()
