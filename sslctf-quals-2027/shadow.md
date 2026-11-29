---
title: "Shadow"
ctf: "SSLCTF QUALS 2027"
date: 2026-11-29
category: crypto
difficulty: hard
points: 797
flag_format: "SSL_CTF{...}"
author: "citr0n"
---

# Shadow

## Условие

Даны 256 строк матрицы `H`, синдром `s` и шифротекст `ct`. Нужно восстановить позиции единиц (индексы от 0 до 511) в двоичном векторе веса 15. Флаг зашифрован потоком, полученным из ключа, вычисленного по списку этих позиций.

## Summary

Смоделировал 512 неизвестных булевых значений, 256 уравнений чётности над `GF(2)` и ограничение веса ровно 15; Z3 восстановил позиции. Из отсортированных индексов получен SHA-256-ключ, которым расшифрован потоковый шифр.

## Solution

Каждая строка `H i h` задаёт уравнение `XOR(x[j] for j where bit j of h is 1) = bit i of s`. Целые числа в файле читаются обычным `int(..., 16)`: в строке явно указан порядок, где бит `j` — это младший бит с индексом `j`. Ограничение `Sum(x) == 15` выбирает вектор точного веса 15. После решения индексы перечисляются по возрастанию; ключ — `SHA256` от их десятичных представлений, соединённых запятыми.

Данные приложены в [`files/shadow-instance.txt`](files/shadow-instance.txt). Сохраните код ниже как `solve.py` в каталоге события и запустите `python3 solve.py`. Требуются Python 3 и пакет `z3-solver` (`python3 -m pip install z3-solver`).

```python
from functools import reduce
from hashlib import sha256
from pathlib import Path
from z3 import Bool, BoolVal, If, Solver, Sum, Xor, is_true, sat

lines = (Path(__file__).parent / "files" / "shadow-instance.txt").read_text().splitlines()
rows, syndrome, ciphertext = [], None, None
for line in lines:
    fields = line.split()
    if not fields:
        continue
    if fields[0] == "H":
        rows.append(int(fields[2], 16))
    elif fields[0] == "s":
        syndrome = int(fields[1], 16)
    elif fields[0] == "ct":
        ciphertext = bytes.fromhex(fields[1])
assert len(rows) == 256 and syndrome is not None and ciphertext is not None

x = [Bool(f"x{i}") for i in range(512)]
solver = Solver()
solver.set(timeout=600_000)
for i, row in enumerate(rows):
    terms = [x[j] for j in range(512) if (row >> j) & 1]
    parity = reduce(Xor, terms) if terms else BoolVal(False)
    solver.add(parity == BoolVal(bool((syndrome >> i) & 1)))
solver.add(Sum([If(bit, 1, 0) for bit in x]) == 15)
if solver.check() != sat:
    raise RuntimeError("Z3 did not find a satisfying assignment")
model = solver.model()
positions = [j for j, bit in enumerate(x)
             if is_true(model.eval(bit, model_completion=True))]
assert len(positions) == 15

key = sha256(",".join(map(str, positions)).encode()).digest()
stream = bytearray()
for counter in range((len(ciphertext) + 31) // 32):
    stream.extend(sha256(key + b"|" + counter.to_bytes(4, "little")).digest())
flag = bytes(a ^ b for a, b in zip(ciphertext, stream))
assert flag.startswith(b"SSL_CTF{") and flag.endswith(b"}")
print(flag.decode())
```

Решение даёт 15 позиций и открытый текст с ожидаемым префиксом и закрывающей скобкой; эти проверки подтверждены артефактами решения.

## Flag

```
SSL_CTF{d3lulu_4ur4_m1nu5}
```

[← К списку writeup-ов SSLCTF QUALS 2027](README.md)
