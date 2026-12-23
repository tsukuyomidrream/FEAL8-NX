"""Учебный FEAL. Для конфиденциальных данных не применять."""

import argparse
import secrets
from pathlib import Path

from .demo import demo
from .files import hash_file, transform_file


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("demo", help="показать контрольные примеры")
    sub.add_parser("keygen", help="создать файл ключа").add_argument("key", type=Path)
    sub.add_parser("hash", help="вычислить сумму Дэвиса — Мейера").add_argument(
        "source", type=Path
    )
    for cmd, description in (
        ("enc", "зашифровать файл"),
        ("dec", "проверить и расшифровать файл"),
    ):
        p = sub.add_parser(cmd, help=description)
        for field in ("key", "source", "target"):
            p.add_argument(field, type=Path)
    args = parser.parse_args()
    try:
        if args.cmd == "keygen":
            with args.key.open("xb") as stream:
                stream.write(secrets.token_bytes(32))
        elif args.cmd == "hash":
            print(hash_file(args.source).hex())
            return
        elif args.cmd in ("enc", "dec"):
            transform_file(args.source, args.target, args.key, args.cmd == "dec")
        else:
            demo()
            return
        print("OK")
    except (ValueError, OSError) as exc:
        parser.exit(1, str(exc) + "\n")
