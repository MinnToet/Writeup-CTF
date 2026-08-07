from itertools import permutations, product

PUB = [14, 5937, 140, 213, 3, 1403, 901, 2009]

cipher_hex = "1b99090e0a6109e30414099a090e0a6f211704f4060a20341b99058c060a1c2809d51cbd0a6104e60a6f1cbd21921c281b9921921cbd090320421cbd203f1b990a72"

vals = [int(cipher_hex[i:i+4], 16) for i in range(0, len(cipher_hex), 4)]


def printable(bs):
    return all(32 <= b <= 126 or b in (9, 10, 13) for b in bs)


def bits_to_byte(bits, reverse=False):
    if reverse:
        bits = bits[::-1]
    x = 0
    for b in bits:
        x = (x << 1) | b
    return x


for perm in permutations(range(8)):
    key = [PUB[i] for i in perm]

    table = {}

    for mask in range(256):
        bits = [(mask >> (7 - i)) & 1 for i in range(8)]
        s = sum(bits[i] * key[i] for i in range(8))
        table[s] = bits

    for rev in (False, True):

        out = []

        ok = True

        for c in vals:
            if c not in table:
                ok = False
                break

            out.append(bits_to_byte(table[c], rev))

        if not ok:
            continue

        data = bytes(out)

        if b"KaliTeam{" in data:
            print("perm =", perm)
            print("reverse =", rev)
            print(data)
            exit()

        if printable(data):
            print("perm =", perm)
            print("reverse =", rev)
            print(data)

print("Done")

#KaliTeam{M4rK14_h3lLm3n_Kn3ps3cK}