"""Формат файла: IV, блоки CBC, затем HMAC-DM от IV и блоков."""

import secrets
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO

from . import modes
from .cipher import FEAL
from .hashing import DaviesMeyer, HmacDM

INTEGRITY_ERROR = "Ошибка целостности: неверный ключ или файл изменён"


def hash_file(path: Path) -> bytes:
    h = DaviesMeyer()
    with path.open("rb") as stream:
        while chunk := stream.read(65536):
            h.update(chunk)
    return h.digest()


def _verify(source: BinaryIO, body: BinaryIO, auth: HmacDM) -> bytes:
    """Сохранить именно проверенные байты для второго прохода."""
    iv = source.read(8)
    auth.update(iv)
    pending = source.read(8)
    while block := source.read(8):
        auth.update(pending)
        body.write(pending)
        pending = block
    if not body.tell() or not secrets.compare_digest(auth.digest(), pending):
        raise ValueError(INTEGRITY_ERROR)
    body.seek(0)
    return iv


def _process(source: BinaryIO, target: BinaryIO, key: bytes, decrypt: bool) -> None:
    if len(key) != 32:
        raise ValueError("Файл ключа должен содержать 32 байта")
    cipher = FEAL(key[:16])
    auth = HmacDM(key[16:])
    if decrypt:
        with TemporaryFile() as body:
            iv = _verify(source, body, auth)
            target.writelines(modes.decrypt(body, cipher, iv))
    else:
        iv = secrets.token_bytes(8)
        target.write(iv)
        auth.update(iv)
        for block in modes.encrypt(source, cipher, iv):
            target.write(block)
            auth.update(block)
        target.write(auth.digest())


def transform(data: bytes, key: bytes, decrypt: bool = False) -> bytes:
    """Интерфейс для небольших сообщений в памяти."""
    output = BytesIO()
    _process(BytesIO(data), output, key, decrypt)
    return output.getvalue()


def transform_file(
    source: Path, target: Path, key_path: Path, decrypt: bool = False
) -> None:
    """Не перезаписывать файлы и удалять неполный результат при ошибке."""
    with key_path.open("rb") as key_file:
        key = key_file.read(33)
    with source.open("rb") as stream:
        output = target.open("xb")
        try:
            with output:
                _process(stream, output, key, decrypt)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
