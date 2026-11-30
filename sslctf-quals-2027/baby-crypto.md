---
title: "baby-crypto"
ctf: "SSLCTF QUALS 2027"
date: 2026-11-28
category: crypto
difficulty: easy
points: 1000
flag_format: "SSL_CTF{...}"
author: "anci31d"
---

# baby-crypto

## Summary

Даны RSA-публичный ключ (`public.pem`, модуль длиной 250 десятичных цифр) и файл `flag.enc`,
зашифрованный RSA-OAEP. Модуль совпадает с известным числом RSA-250, факторизация которого
опубликована в FactorDB, — этого достаточно для восстановления приватного ключа и расшифровки.

## Solution

### Шаг 1: изучить публичный ключ и факторизовать модуль

`openssl rsa -pubin -in public.pem -text` показывает 829-битный модуль с `e = 65537`:

- `n = 2140324650240744961264423072839333563008614715144755017797754920881418023447140136643345519095804679610992851872470914587687396261921557363047454770520805119056493106687691590019759405693457452230589325976697471681738069364894699871578494975937497937`
- `e = 65537`

Запрос к FactorDB (`https://factordb.com/api?query=<n>`) возвращает статус `FF` и оба простых делителя:

- `p = 33372027594978156556226010605355114227940760344767554666784520987023841729210037080257448673296881877565718986258036932062711`
- `q = 64135289477071580278790190170577389084825014742943447208116859632024532344630238623598752668347708737661925585694639798853367`

### Шаг 2: собрать приватный ключ и расшифровать `flag.enc`

Из `d = pow(e, -1, (p-1)*(q-1))` собирается приватный ключ, `flag.enc` расшифровывается
`PKCS1_OAEP` с хешем SHA-256 (именно он использовался при шифровании):

```python
#!/usr/bin/env python3
import json
import urllib.request
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA


def main() -> None:
    pub = RSA.import_key(open("public.pem", "rb").read())

    with urllib.request.urlopen(f"https://factordb.com/api?query={pub.n}", timeout=15) as resp:
        data = json.load(resp)

    assert data["status"] == "FF", f"Unexpected FactorDB status: {data['status']}"
    p = int(data["factors"][0][0])
    q = int(data["factors"][1][0])
    assert p * q == pub.n

    phi = (p - 1) * (q - 1)
    d = pow(pub.e, -1, phi)
    priv = RSA.construct((pub.n, pub.e, d, p, q))

    ciphertext = open("flag.enc", "rb").read()
    plaintext = PKCS1_OAEP.new(priv, hashAlgo=SHA256).decrypt(ciphertext)
    print(plaintext.decode())


if __name__ == "__main__":
    main()
```

## Flag

```text
SSL_CTF{kn0wnf4ct0r5}
```

[← К райтапам SSLCTF QUALS 2027](README.md)
