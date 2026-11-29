# SSLCTF QUALS 2027

| | |
|---|---|
| **Формат флага** | `SSL_CTF{...}` |
| **Решено** | 11 тасок |
| **Райтапов в репозитории** | 4 из 11 |

## Райтапы

| Таск | Автор | Категория | Сложность | Очки | Суть решения |
|---|---|---|---|---:|---|
| [Shadow](shadow.md) | citr0n | crypto | hard | 797 | Z3: система parity-уравнений и вектор веса 15; SHA-256-поток |
| [Рюкзак](rucksack.md) | citr0n | ppc | hard | 973 | LLL/BKZ-36 для subset-sum и SHA-256-поток |
| [Последний шанс](last-chance.md) | citr0n | reverse | hard | 999 | Изолированная VM, `ptrace`-трассировка verifier и восстановление SquashFS |
| [beer_market](beer-market.md) | citr0n | pwn | hard | 1000 | Heap overflow, утечки, tcache poisoning и `free@GOT` → `system` |

## Остальные решённые таски

В L.A.R.P. отмечены решёнными, но воспроизводимый путь пока не опубликован: `baby-rev`, `baby-crypto`, `baby-forensics`, `baby-pwn`, `baby-rop`, `Troika`, `Afterglow`.

CTFd больше не отдаёт детали challenge после завершения соревнования (ответ API: HTTP 403, `SSLCTF QUALS 2027 has ended`). Для пяти `baby-*` недостающие challenge-файлы не сохранились локально; для `Troika` и `Afterglow` недостаточно сохранённых материалов решения для честного воспроизведения. Райтапы появятся после получения исходных файлов и/или полного solve-пути; выводы не выдумывались.

---

[← Ко всем CTF](../README.md)
