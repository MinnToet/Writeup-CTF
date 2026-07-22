from string import ascii_lowercase

garbage_hex = "96dbcaae807788b5e3abae8e91dc467bd6b5291094a33033c7f47fb66cccf6d41b2bc01426033a73f444fa44eb412e3ee249"
flag_hex = "2d4f326d141f0c75e1ff445d23b39880581c09e0585645eab8"

garb = bytes.fromhex(garbage_hex)
flag = bytes.fromhex(flag_hex)

L = len(flag)          # original key length (FLAG length)
assert len(garb) == 2 * L

alphabet = [ord(c) for c in ascii_lowercase]


def reverse_bits(x):
    y = 0
    for i in range(8):
        y |= ((x >> i) & 1) << (7 - i)
    return y


def extend_byte(x):
    """
    Return upper nibble produced from x.
    Lower nibble is random.
    """
    r = 0
    for i in range(4):
        pair = (x >> (2 * i)) & 3
        bit = (pair & 1) ^ (pair >> 1)
        r |= bit << (7 - i)
    return r >> 4

 

cands = []

for i in range(L):
    S = []

    for ch in alphabet:
        k = garb[i] ^ ch

        upper = extend_byte(k)
 
        upper2 = garb[L + i] >> 4

        if upper == upper2:
            S.append(k)

    cands.append(S)

for i, S in enumerate(cands):
    print(i, len(S))
 
key = [None] * L


def dfs(pos):
    if pos == L:
        return True

    for k in cands[pos]:
        key[pos] = k
        if dfs(pos + 1):
            return True

    return False


dfs(0)

key = bytes(key)

scrambled = bytes(reverse_bits(x) for x in key)

plain = bytes(flag[i] ^ scrambled[i] for i in range(L))

print()
print("Recovered key :", key.hex())
print("Plaintext :", plain)
#Flag: grodno{meowMeoWmEOwmeeoowMEOWWW} 