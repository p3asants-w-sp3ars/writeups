---
title: "Рюкзак"
ctf: "SSLCTF QUALS 2027"
author: "citr0n"
date: 2026-11-29
category: ppc
difficulty: hard
points: 973
flag_format: "SSL_CTF{...}"
---

# Рюкзак

## Условие

Дан набор из 80 целых весов и целевая сумма. Найдите индексы элементов, сумма которых равна цели. Они задают ключ для расшифрования флага.

## Summary

Решение subset-sum сводится к поиску вектора короткой решётки в 81-мерном embedding. После LLL и BKZ с размером блока 36 извлекаются выбранные индексы; их строковое представление вместе с SHA-256-потоком расшифровывает ciphertext.

## Solution

Данные приложены в [`files/rucksack-instance.txt`](files/rucksack-instance.txt). Файл имеет строки `n N`, `target INTEGER`, по одной строке `w INDEX INTEGER` на вес и `ct HEX` для ciphertext; строки с `#` — комментарии. Сохраните код ниже как `solve.py` в каталоге события и запустите `python3 solve.py`. Требуются Python 3, `fpylll` и его системные зависимости (GMP/MPIR и fplll). Основание embedding — строки `(e_i, w_i)` и `(0, -target)`; найденная двоичная строка с нулевой последней координатой проверяется точной суммой.

```python
from hashlib import sha256
from pathlib import Path
from fpylll import IntegerMatrix, LLL, BKZ


def parse(path):
    n = target = None
    weights = {}
    ct = None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            fields = line.split()
            if fields[0] == "n" and len(fields) == 2:
                n = int(fields[1])
            elif fields[0] == "target" and len(fields) == 2:
                target = int(fields[1])
            elif fields[0] == "w" and len(fields) == 3:
                weights[int(fields[1])] = int(fields[2])
            elif fields[0] == "ct" and len(fields) == 2:
                ct = bytes.fromhex(fields[1])
            else:
                raise ValueError(f"unrecognized input line: {raw.rstrip()!r}")
    if n is None or target is None or ct is None or set(weights) != set(range(n)):
        raise ValueError("incomplete or inconsistent instance")
    return n, target, [weights[i] for i in range(n)], ct


n, target, weights, ct = parse(Path(__file__).parent / "files" / "rucksack-instance.txt")
basis = IntegerMatrix(n + 1, n + 1)
for i, weight in enumerate(weights):
    basis[i, i] = 1
    basis[i, n] = weight
basis[n, n] = -target

LLL.reduction(basis)
BKZ.reduction(basis, BKZ.Param(block_size=36))
solutions = []
for r in range(n + 1):
    row = [int(basis[r, c]) for c in range(n + 1)]
    if row[n] == 0 and all(x in (0, 1) for x in row[:n]):
        indices = [i for i, x in enumerate(row[:n]) if x]
        if sum(weights[i] for i in indices) == target:
            solutions.append(indices)
if len(solutions) != 1:
    raise ValueError(f"expected one checked binary solution, got {len(solutions)}")
indices = solutions[0]
key = ",".join(map(str, indices)).encode("ascii")
stream = bytearray()
counter = 0
while len(stream) < len(ct):
    stream.extend(sha256(key + b"|" + counter.to_bytes(4, "little")).digest())
    counter += 1
flag = bytes(a ^ b for a, b in zip(ct, stream))
if not flag.startswith(b"SSL_CTF{") or not flag.endswith(b"}"):
    raise ValueError("decrypted plaintext does not have expected flag framing")
print(flag.decode("ascii"))
```

Решение воспроизводимо при наличии `fpylll` с его нативными зависимостями; оно намеренно не включает установщик платформенных библиотек. Применённый solve evidence фиксирует извлечённые индексы и проверку framing; задача решается офлайн из экземпляра.

## Flag

```text
SSL_CTF{y4_t3by4_m0gnu_4nl4k}
```

[← К райтапам соревнования](README.md)
