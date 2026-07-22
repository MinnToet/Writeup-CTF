from math import gcd
from sympy import mod_inverse
from cryptography.hazmat.primitives import serialization

with open(r"public1.pem","rb") as f:
    pub1 = serialization.load_pem_public_key(f.read()).public_numbers()

with open(r"public2.pem","rb") as f:
    pub2 = serialization.load_pem_public_key(f.read()).public_numbers()

n1 = pub1.n
n2 = pub2.n
e = pub1.e

p = gcd(n1, n2)
q = n1 // p

phi = (p - 1) * (q - 1)
d = mod_inverse(e, phi)

with open(r"ciphertext.txt") as f:
    c = int(f.read().strip())

m = pow(c, d, n1)
print(m.to_bytes((m.bit_length()+7)//8, "big").decode())

#TBCTF{C0mm0n_Pr1m3s_Ar3_D34dly}