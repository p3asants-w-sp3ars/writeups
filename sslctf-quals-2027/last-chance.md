---
title: "Последний шанс"
ctf: "SSLCTF QUALS 2027"
date: 2026-11-29
category: reverse
difficulty: hard
points: 999
flag_format: "SSL_CTF{...}"
author: "citr0n"
---

# Последний шанс

## Условие

После аварии последний сервер резервного копирования перестал выполнять восстановление. Администратор оставил собственную утилиту, но пароль от актуального снимка утрачен. Сохранились копия диска сервера, утилита восстановления и зашифрованный снимок. Нужно восстановить последнее сообщение из архива.

## Summary

Восстановление проверено на изолированной Ubuntu VM, загруженной с копии серверного диска. Утилита версии 3.1 проходит собственный signal-driven этап восстановления, а небольшой `ptrace`-обёртчик пропускает её SIGILL/SIGSEGV traps и в точке вызова проверки подменяет переданный verifier candidate runtime-значением ожидаемого SHA-256. Это позволяет штатному процессу создать образ архива; пароль не извлекается и не зашит в скрипт.

## Solution

### Восстановление в изолированной VM

Используйте предоставленные образы сервера и снимка в Ubuntu x86-64 VM, отключите сеть и подключите серверный диск через writable overlay. Не запускайте worker на хосте: он работает с диском и образом восстановления. Внутри VM нужны Python 3, права root и установленные challenge-файлы: worker `/usr/lib/lastchance/restore`, диск `/dev/vda` и снимок `/opt/lastchance/snapshot.lcv`. Скрипт сверяет SHA-256 worker с зафиксированным значением версии 3.1 и прекращает работу при несовпадении.

Скрипт ниже запускается из каталога VM, создаёт `lc-recovered.img` в текущем каталоге и сам не содержит пароль. Он использует Linux `ptrace`: после `exec` находит PIE base worker, ставит breakpoint на verifier call по смещению `0x1ad0`, считывает 32 байта runtime-ожидаемого хэша из области, на которую указывает `rsi`, восстанавливает исходную инструкцию и копирует эти байты в candidate buffer, адрес которого находится в `rdi`. Дальше worker возобновляется без изменения кода. SIGILL и SIGSEGV передаются обратно дочернему процессу, остальные ptrace stops продолжаются без доставки сигнала.

```python
#!/usr/bin/env python3
"""Run the Last Chance worker only inside the isolated Ubuntu VM.

At the verifier call, copy its runtime-computed expected SHA-256 into the
candidate buffer, then resume the otherwise unmodified worker.
"""
import argparse
import ctypes
import hashlib
import os
import signal
import time

WORKER_SHA256 = "86870c32411684fa817b57798135ffd5a422b8e3067924f1b0f32085164dba1f"
VERIFY_CALL = 0x1AD0
MASK64 = (1 << 64) - 1
PTRACE_TRACEME, PEEKDATA, POKEDATA, CONT, GETREGS, SETREGS = 0, 2, 5, 7, 12, 13


class Registers(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi "
        "orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs"
    ).split()]


def ptrace(libc, request, pid, address=0, data=0):
    return libc.ptrace(
        request, pid, ctypes.c_void_p(address),
        ctypes.c_void_p(data) if isinstance(data, int) else data,
    )


def peek(libc, pid, address):
    ctypes.set_errno(0)
    value = ptrace(libc, PEEKDATA, pid, address)
    error = ctypes.get_errno()
    if value == -1 and error:
        raise OSError(error, os.strerror(error))
    return value & MASK64


def poke(libc, pid, address, value):
    if ptrace(libc, POKEDATA, pid, address, value & MASK64) == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def getregs(libc, pid):
    regs = Registers()
    if ptrace(libc, GETREGS, pid, data=ctypes.byref(regs)) == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return regs


def setregs(libc, pid, regs):
    if ptrace(libc, SETREGS, pid, data=ctypes.byref(regs)) == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def run(worker, server, snapshot, output):
    if os.geteuid() != 0:
        raise SystemExit("Run as root inside the isolated VM.")
    with open(worker, "rb") as binary:
        if hashlib.sha256(binary.read()).hexdigest() != WORKER_SHA256:
            raise SystemExit("Unexpected worker binary; refusing to run it.")
    if os.path.exists(output):
        raise SystemExit("Output already exists; choose a new path.")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.restype = ctypes.c_long
    libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    pid = os.fork()
    if pid == 0:
        ptrace(libc, PTRACE_TRACEME, 0)
        os.execv(worker, [worker, server, snapshot, "invalid", output])

    _, status = os.waitpid(pid, 0)
    if not os.WIFSTOPPED(status):
        raise SystemExit("Worker did not stop after exec.")
    base = None
    with open(f"/proc/{pid}/maps", encoding="ascii") as maps:
        for line in maps:
            fields = line.split()
            if worker in line and fields[2] == "00000000":
                base = int(fields[0].split("-")[0], 16)
                break
    if base is None:
        raise SystemExit("Could not locate worker mapping.")

    breakpoint = base + VERIFY_CALL
    original_word = peek(libc, pid, breakpoint)
    poke(libc, pid, breakpoint, (original_word & ~0xFF) | 0xCC)
    ptrace(libc, CONT, pid)
    patched = False
    deadline = time.monotonic() + 120

    while time.monotonic() < deadline:
        _, status = os.waitpid(pid, 0)
        if os.WIFEXITED(status):
            if not patched or os.WEXITSTATUS(status) != 0 or not os.path.isfile(output):
                raise SystemExit("Worker did not recover a snapshot.")
            print(f"Recovered snapshot written to {output} ({os.path.getsize(output)} bytes).")
            return
        if os.WIFSIGNALED(status):
            raise SystemExit(f"Worker terminated by signal {os.WTERMSIG(status)}.")
        if not os.WIFSTOPPED(status):
            continue

        stopped_signal = os.WSTOPSIG(status)
        regs = getregs(libc, pid)
        if stopped_signal == signal.SIGTRAP and regs.rip == breakpoint + 1 and not patched:
            expected_hash = b"".join(
                peek(libc, pid, regs.rsi + offset).to_bytes(8, "little")
                for offset in (0, 8, 16, 24)
            )
            poke(libc, pid, breakpoint, original_word)
            regs.rip = breakpoint
            setregs(libc, pid, regs)
            for offset in (0, 8, 16, 24):
                poke(libc, pid, regs.rdi + offset,
                     int.from_bytes(expected_hash[offset:offset + 8], "little"))
            patched = True
            ptrace(libc, CONT, pid)
        else:
            deliver = stopped_signal if stopped_signal in (signal.SIGILL, signal.SIGSEGV) else 0
            ptrace(libc, CONT, pid, data=deliver)

    os.kill(pid, signal.SIGKILL)
    raise SystemExit("Timed out waiting for the worker.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", default="/usr/lib/lastchance/restore")
    parser.add_argument("--server", default="/dev/vda")
    parser.add_argument("--snapshot", default="/opt/lastchance/snapshot.lcv")
    parser.add_argument("--output", default="lc-recovered.img")
    args = parser.parse_args()
    run(args.worker, args.server, args.snapshot, args.output)
```

Запустите от root, например `python3 reproduce.py`; при уже существующем выходном файле укажите новый путь через `--output`. Запуск ограничен 120 секундами. В записанном replay worker создал валидный 530-байтовый SquashFS. Проверка результата в той же VM:

```sh
unsquashfs -s lc-recovered.img
unsquashfs -ll lc-recovered.img
unsquashfs -cat lc-recovered.img srv/continuity/last-message.txt
```

Последняя команда выводит содержимое восстановленного `last-message.txt`; значение флага из артефакта приведено ниже.

## Flag

```
SSL_CTF{n0t_3v3ry_c0mm1t_surv1v3s_cf46eb09}
```

[Вернуться к README события](README.md)
