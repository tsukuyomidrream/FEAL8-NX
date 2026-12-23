from .cipher import FEAL, xor


def demo() -> None:
    k = bytes.fromhex("0123456789ABCDEF")
    zero = bytes(8)
    for key, n in ((k, 8), (k * 2, 8), (k * 2, 32)):
        out = FEAL(key, n).block(zero)
        print(n, key.hex().upper(), out.hex().upper())
    for n in (8, 32):
        base = FEAL(k * 2, n).block(zero)
        for label, key, msg in [
            ("P", k * 2, bytes(7) + b"\1"),
            ("K", (k * 2)[:-1] + b"\xee", zero),
        ]:
            out = FEAL(key, n).block(msg)
            count = int.from_bytes(xor(base, out), "big").bit_count()
            print(n, label, out.hex().upper(), count, f"{100 * count / 64:.4f}%")
