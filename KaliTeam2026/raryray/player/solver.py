#!/usr/bin/env python3
"""
Cach dung:
    python3 exploit_rayray.py                 # chay local (process, chi Linux)
    python3 exploit_rayray.py HOST PORT        # chay remote (moi he dieu hanh)
"""
import sys
import time

from pwn import context, process, remote, log

context.log_level = "info"

BIN_PATH = "./rayray"

MAX_ATTEMPTS = 30          # so lan thu ket noi lai toi da


def _to_signed32(v):
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _glibc_srand(seed): 
    seed &= 0xFFFFFFFF
    r = [seed if seed != 0 else 1]
    for i in range(1, 31):
        prev = _to_signed32(r[i - 1])
        hi = int(prev / 127773)          
        lo = prev - hi * 127773
        word = 16807 * lo - 2836 * hi
        if word < 0:
            word += 2147483647
        r.append(word & 0xFFFFFFFF)
    for i in range(31, 34):
        r.append(r[i - 31])
    for i in range(34, 344):
        r.append((r[i - 31] + r[i - 3]) & 0xFFFFFFFF)
    return r


def _glibc_rand_next(r):
    idx = len(r)
    val = (r[idx - 31] + r[idx - 3]) & 0xFFFFFFFF
    r.append(val)
    return val >> 1


def predict_index(seed: int) -> int: 
    r = _glibc_srand(seed)
    return _glibc_rand_next(r) % 100


def start():
    if len(sys.argv) >= 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(BIN_PATH)


def try_once():
    io = start()
    t_now = int(time.time())

    io.recvuntil(b"Block number:")

    guess = predict_index(t_now)
    log.info(f"seed du doan = {t_now} -> guess block {guess}")

    io.sendline(str(guess).encode())
    out = io.recvall(timeout=2)

    if b"No flag here" not in out and b"DATA:" in out:
        log.success("Doan trung block chua flag!")
        print(out.decode(errors="replace"))
        return True

    io.close()
    return False


def main():
    for attempt in range(1, MAX_ATTEMPTS + 1):
        log.info(f"--- Lan thu {attempt}/{MAX_ATTEMPTS} ---")
        if try_once():
            return
    log.failure()


if __name__ == "__main__":
    main()

#KaliTeam{131ece47-ffb5-4d5c-84f3-78074f0734f0} - flag dua tren host port