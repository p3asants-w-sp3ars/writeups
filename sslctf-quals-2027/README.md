# SSLCTF QUALS 2027

| | |
|---|---|
| **Даты** | 28.11.2026 |
| **Формат флага** | `SSL_CTF{...}` |
| **Решено** | 11 тасок |
| **Райтапов в репозитории** | 11 из 11 |

## Райтапы

| Таск | Автор | Категория | Сложность | Очки | Суть решения |
|---|---|---|---|---:|---|
| [Shadow](shadow.md) | citr0n | crypto | hard | 797 | Z3: система parity-уравнений и вектор веса 15; SHA-256-поток |
| [Рюкзак](rucksack.md) | citr0n | ppc | hard | 973 | LLL/BKZ-36 для subset-sum и SHA-256-поток |
| [Последний шанс](last-chance.md) | citr0n | reverse | hard | 999 | Изолированная VM, `ptrace`-трассировка verifier и восстановление SquashFS |
| [beer_market](beer-market.md) | citr0n | pwn | hard | 1000 | Heap overflow, утечки, tcache poisoning и `free@GOT` → `system` |
| [baby-crypto](baby-crypto.md) | anci31d | crypto | easy | 1000 | Модуль — известное RSA-250; факторизация из FactorDB и OAEP-расшифровка |
| [baby-forensics](baby-forensics.md) | anci31d | forensics | easy | 1000 | Реassembly протокола `SFT1` из pcap и XOR-ключ по сигнатуре PNG |
| [baby-pwn](baby-pwn.md) | anci31d | pwn | easy | 1000 | Переполнение стека без canary → переход на неиспользуемую win-функцию |
| [baby-rop](baby-rop.md) | anci31d | pwn | easy | 1000 | ROP-цепочка из трёх `pop`-гаджетов с вызовом `grant_access` |
| [baby-rev](baby-rev.md) | anci31d | reverse | easy | 1000 | Инверсия табличной проверки перестановка/XOR/сложение |
| [Troika](troika.md) | anci31d | crypto | hard | — | Логарифмическая производная в GF(3): линейные системы по разрядам `d_i` |
| [Afterglow](afterglow.md) | anci31d | hardware | medium | — | Накопление точек PPI по окнам послесвечения P7-фосфора |

---

[← Ко всем CTF](../README.md)
