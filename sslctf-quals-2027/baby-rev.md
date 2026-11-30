---
title: "baby-rev"
ctf: "SSLCTF QUALS 2027"
date: 2026-11-28
category: reverse
difficulty: easy
points: 1000
flag_format: "SSL_CTF{...}"
author: "anci31d"
---

# baby-rev

## Summary

ELF64 без PIE и без strip читает строку из stdin, требует длину ровно 20 байт и проверяет её
посимвольным сравнением, собранным из четырёх статических таблиц в `.rodata`: перестановки
позиций, повторяющегося XOR-ключа, повторяющегося аддитивного ключа и 20-байтового эталона.
Инверсия проверки восстанавливает принимаемую строку — это и есть флаг.

## Solution

### Шаг 1: найти проверку и её таблицы

`main` читает строку, отрезает перевод строки и требует `strlen == 20`. Дальше для каждого
`i` из `0..19` вычисляется:

```text
flag[perm[i]] ^ key[i % 8] + addv[i % 5] == target[i]
```

Символы и `objdump -s -j .rodata` дают все четыре таблицы:

| таблица | адрес | байты |
| --- | --- | --- |
| `perm[20]` | `0x402020` | `03 0a 11 04 0b 12 05 0c 13 06 0d 00 07 0e 01 08 0f 02 09 10` |
| `key[8]` | `0x402070` | `5a 13 c7 2e 91 44 0b f2` |
| `addv[5]` | `0x402078` | `1d 53 07 6b 2f` |
| `target[20]` | `0x402080` | `22 b4 fe d8 2b 53 b2 8e 92 84 d0 d0 f1 e2 87 9f 91 66 5f 85` |

### Шаг 2: инвертировать проверку

Каждый выходной символ независим, поэтому он восстанавливается как
`flag[perm[i]] = (target[i] - addv[i % 5]) ^ key[i % 8]`:

```python
#!/usr/bin/env python3
import struct

b = open("baby-rev", "rb").read()
perm = struct.unpack_from("<20I", b, 0x2020)   # .rodata file offsets
key = b[0x2070:0x2078]
addv = b[0x2078:0x207D]
target = b[0x2080:0x2094]

flag = bytearray(20)
for i in range(20):
    flag[perm[i]] = ((target[i] - addv[i % 5]) & 0xFF) ^ key[i % 8]
print(flag.decode())
```

Подстановка результата обратно в бинарник подтверждает решение:

```console
$ printf '%s\n' 'SSL_CTF{p3rmut3dx0r}' | ./baby-rev
access granted
```

## Flag

```
SSL_CTF{p3rmut3dx0r}
```

[← К райтапам SSLCTF QUALS 2027](README.md)
