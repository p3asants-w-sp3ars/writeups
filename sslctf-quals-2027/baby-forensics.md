---
title: "baby-forensics"
ctf: "SSLCTF QUALS 2027"
date: 2026-11-28
category: forensics
difficulty: easy
points: 1000
flag_format: "SSL_CTF{...}"
author: "anci31d"
---

# baby-forensics

## Summary

В `capture.pcap` — 10 TCP-потоков с файлами, упакованными в самодельный протокол `SFT1`.
Сборка чанков потока № 9 даёт 24 565 байт, зашифрованных 8-байтовым повторяющимся XOR;
ключ восстанавливается по сигнатуре PNG, а флаг лежит в `tEXt`-чанке `Comment` полученной
картинки 96×96.

## Solution

### Шаг 1: разобрать `SFT1` из `capture.pcap`

`tshark -r capture.pcap -q -z conv,tcp` показывает 10 соединений с `10.20.30.55` на
`10.20.30.40:4444`. Каждый поток — последовательность 14-байтовых фреймов `SFT1`
(`>4sB3sIH`: магия `SFT1`, тип записи, 3-байтовый идентификатор, номер последовательности,
длина payload). `type == 1` — метаданные (в потоке 9 — `capture.dat`), `type == 2` — куски
данных, `type == 3` — конец потока.

### Шаг 2: восстановить XOR-ключ и вытащить комментарий из PNG

Склейка всех `type == 2` потока 9 даёт 24 565 байт, начинающихся с `1bd3dd63f32bb209`.
XOR первых 8 байт со стандартной сигнатурой PNG (`89504e470d0a1a0a`) даёт ключ
`92839324fe21a803`. Расшифрованный payload — корректный PNG 96×96 с `tEXt`-чанком
(`Comment`), в котором и лежит флаг:

```python
#!/usr/bin/env python3
import struct
import subprocess


def extract_sft1_stream(pcap_path: str, stream_idx: int) -> bytes:
    raw_out = subprocess.check_output(
        ["tshark", "-r", pcap_path, "-q", "-z", f"follow,tcp,raw,{stream_idx}"],
        text=True,
    )
    stream_bytes = b"".join(
        bytes.fromhex(line.strip())
        for line in raw_out.splitlines()
        if line.strip() and all(c in "0123456789abcdef" for c in line.strip())
    )

    pos = 0
    payload = bytearray()
    while pos < len(stream_bytes):
        magic, rec_type, _ident, _seq, length = struct.unpack_from(">4sB3sIH", stream_bytes, pos)
        assert magic == b"SFT1"
        chunk = stream_bytes[pos + 14 : pos + 14 + length]
        if rec_type == 2:
            payload.extend(chunk)
        pos += 14 + length
    return bytes(payload)


def main() -> None:
    encrypted = extract_sft1_stream("capture.pcap", 9)

    png_magic = bytes.fromhex("89504e470d0a1a0a")
    xor_key = bytes(a ^ b for a, b in zip(encrypted[:8], png_magic))
    png_data = bytes(b ^ xor_key[i % len(xor_key)] for i, b in enumerate(encrypted))

    pos = 8
    while pos < len(png_data):
        length = struct.unpack_from(">I", png_data, pos)[0]
        ctype = png_data[pos + 4 : pos + 8]
        cdata = png_data[pos + 8 : pos + 8 + length]
        if ctype == b"tEXt":
            keyword, value = cdata.split(b"\x00", 1)
            if keyword == b"Comment":
                print(value.decode())
                return
        pos += 12 + length


if __name__ == "__main__":
    main()
```

## Flag

```text
SSL_CTF{str34mr34ss3mbly}
```

[← К райтапам SSLCTF QUALS 2027](README.md)
