from binascii import unhexlify

MOD = 1 << 32
A = 1664525
C = 1013904223

ct = unhexlify(
"1b89ad17b196d415f519f17c9bfa709ac9a7a71605c6d91a7f08fcbb08c2833298388913e843bb0b8bd7bca262207fd861db5440715da4e2916b6245e450df243c6398e0c27fe8d83044b2a4100b83783e65fd27969f9a0adef8decede83339001f71e7fc83a3f7c415c0362d61a28d8d9e83970c840093a0fb6f0a1"
)

def keystream(seed, length):
    state = seed & 0xFFFFF
    out = bytearray()
    for _ in range(length):
        state = (A * state + C) & 0xffffffff
        out.append((state >> 24) & 0xff)
    return out

for seed in range(1 << 20):
    ks = keystream(seed, len(ct))
    pt = bytes(c ^ k for c, k in zip(ct, ks))

    # printable heuristic
    if all(9 <= b <= 126 or b in (10, 13) for b in pt):
        print("seed =", seed)
        print(pt.decode(errors="ignore"))
        print("-" * 80)

#grodno{7h15_w45_4_7r1umph_bu7_7h3_533d_w45_700_5m4ll}