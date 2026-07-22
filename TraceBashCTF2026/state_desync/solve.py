import binascii

ct = binascii.unhexlify(
    "1ad9756e666a336be1388c7d132c0a83aecfb9735366374196e187f78e38ece6"
)

def custom_sbox(val):
    return ((val ^ 0x5A) + 0x33) & 0xFF

def decrypt(ciphertext, seed_a, seed_b):
    state_a = seed_a
    state_b = seed_b
    out = bytearray()

    for c in ciphertext:
        clock_steps = (state_a & 0x0F) + 1

        for _ in range(clock_steps):
            feedback = (
                ((state_b >> 7) ^
                 (state_b >> 5) ^
                 (state_b >> 2) ^
                 (state_b >> 1))
            ) & 1

            state_b = ((state_b << 1) | feedback) & 0xFF

        state_a = custom_sbox(state_a ^ state_b)

        keystream = custom_sbox(state_b) ^ state_a

        out.append(c ^ keystream)

    return bytes(out)


for sa in range(256):
    for sb in range(256):
        pt = decrypt(ct, sa, sb)

        # printable?
        if all(32 <= x <= 126 for x in pt):
            print(sa, sb, pt)

        # common CTF flags
        if b"flag" in pt.lower() or b"ctf{" in pt.lower() or b"grey{" in pt.lower():
            print("FOUND")
            print(sa, sb)
            print(pt)
            raise SystemExit
        
#TBCTF{h1dd3n_st4t3_m4chin3_f4il}