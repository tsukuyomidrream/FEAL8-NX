"""Проверка TXT, BMP и ZIP с замерами времени."""

import secrets
import struct
import time
import zipfile
from io import BytesIO
from unittest import TestCase

from feal import dm, transform


class FormatTests(TestCase):
    def test_formats(self) -> None:
        key = secrets.token_bytes(32)
        text = ("Даяна и Наиль, 09-311.\n" * 60).encode()
        pixels = bytes(range(192))
        header = struct.pack(
            "<2sIHHIIiiHHIIiiII",
            b"BM",
            246,
            0,
            0,
            54,
            40,
            8,
            8,
            1,
            24,
            0,
            192,
            0,
            0,
            0,
            0,
        )
        samples = {"text.txt": text, "image.bmp": header + pixels}
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in samples.items():
                archive.writestr(zipfile.ZipInfo(name), data)
        samples["data.zip"] = buffer.getvalue()
        for name, data in samples.items():
            start = time.perf_counter()
            enc = transform(data, key)
            mid = time.perf_counter()
            dec = transform(enc, key, True)
            end = time.perf_counter()
            self.assertEqual(dec, data, name)
            print(
                name,
                len(data),
                len(enc),
                dm(data).hex(),
                dm(dec).hex(),
                round((mid - start) * 1000, 1),
                round((end - mid) * 1000, 1),
            )
