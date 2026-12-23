from struct import pack, unpack


def s(x: int, y: int, delta: int = 0) -> int:
    """Сложение по модулю 256 и циклический сдвиг на два бита."""
    t = (x + y + delta) & 255
    return ((t << 2) | (t >> 6)) & 255


def f(x: int, k: int) -> int:
    """Раундовая функция для 32-битной половины блока."""
    a, b, c, d = pack(">I", x)
    u = a ^ b ^ (k >> 8)
    v = c ^ d ^ (k & 255)
    b = s(u, v, 1)
    c = s(v, b)
    return (s(a, b) << 24) | (b << 16) | (c << 8) | s(d, c, 1)


def fk(x: int, y: int) -> int:
    """Шаг развёртывания ключа (NTT, раздел 4)."""
    a, b, c, d, p, q, r, t = pack(">II", x, y)
    v = c ^ d
    b = s(a ^ b, v ^ p, 1)
    c = s(v, b ^ q)
    return (s(a, b ^ r) << 24) | (b << 16) | (c << 8) | s(d, c ^ t, 1)


class FEAL:
    """FEAL-N или FEAL-NX в зависимости от длины ключа."""

    def __init__(self, key: bytes, rounds: int = 32) -> None:
        if len(key) not in (8, 16) or rounds < 2 or rounds % 2:
            raise ValueError("Нужен ключ 8 или 16 байт и чётное число раундов >= 2")
        a, b, x, y = unpack(">4I", key.ljust(16, b"\0"))
        # Для короткого ключа правая половина равна нулю.
        q = (x ^ y, x, y)
        d = 0
        words = []
        for i in range(rounds // 2 + 4):
            d, a, b = a, b, fk(a, b ^ d ^ q[i % 3])
            words.append(b)
        self.k = [v for w in words[:-4] for v in (w >> 16, w & 65535)]
        self.pre = words[-4:-2]
        self.post = words[-2:]

    def block(self, data: bytes, reverse: bool = False) -> bytes:
        """Обработать один блок по разделам 2 и 3 спецификации NTT."""
        if len(data) != 8:
            raise ValueError("Блок должен содержать 8 байт")
        first, last = (self.post, self.pre) if reverse else (self.pre, self.post)
        left, right = unpack(">II", data)
        left ^= first[0]
        right ^= first[1] ^ left
        for k in reversed(self.k) if reverse else self.k:
            left, right = right, left ^ f(right, k)
        return pack(">II", right ^ last[0], left ^ right ^ last[1])


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))
