from Crypto.PublicKey import RSA
from Crypto.Util.number import *
from math import isqrt
import gmpy2
from sympy import symbols, Poly, gcd

pub = RSA.import_key(open("public.pem","rb").read())

n = pub.n
e = pub.e

c1 = int("1510178335684696714685873327665405693229817332517436339238069263675038307589584214991972178491921220047341835361716706161178163416700415404625350002926181882456823502803410544652350146140381718735302345248628063873660985533045721106554846156052438592114307314518801187292144516375694416824050266212100756386275261659120818929352793001849091258812215056569210688323608477486845658209486811020289125")

c2 = int("3609295645705662540044855008243054365350192600605141370245424986994959926638492546887337413790549139187480476785427123220087473450876182596851045924928251593513173505332946948102427079420393467365270853577244702869375179960380036509819716874669828921269331392072342996230205000587709059408970764540586263926166415953866205713837484492604885356068778972289745706137303021097189730935932700998705875484035375")

a = 1337
b = int("5577100914618608347433571795909361526455637706263378490")

print("[+] n bits =", n.bit_length())
print("[+] e =", e)


def check(m):
    if m < 0:
        return
    try:
        bs = long_to_bytes(int(m))
        if all(32 <= x < 127 or x in [10,13] for x in bs):
            print(bs)
        if b"flag" in bs.lower():
            print("="*60)
            print(bs)
            print("="*60)
    except:
        pass


print("\n=== cube root attack ===")
for c in [c1,c2]:
    r, ok = gmpy2.iroot(c,3)
    if ok:
        print("perfect cube")
        check(r)

print("\n=== small shift ===")
for delta in range(-5000,5001):
    for c in [c1,c2]:
        x, ok = gmpy2.iroot(c+delta*n,3)
        if ok:
            check(x)

print("\n=== test m+a ===")
for delta in range(5000):
    x, ok = gmpy2.iroot(c1+delta*n,3)
    if ok:
        check(x-a)

print("\n=== test m+b ===")
for delta in range(5000):
    x, ok = gmpy2.iroot(c2+delta*n,3)
    if ok:
        check(x-b)

print("\n=== gcd tests ===")
print("gcd(c1,n) =", gmpy2.gcd(c1,n))
print("gcd(c2,n) =", gmpy2.gcd(c2,n))
print("gcd(c1-c2,n) =", gmpy2.gcd(abs(c1-c2),n))

print("\n=== try linear relation ===")
x = symbols('x')

tests = [
    Poly(x**3-c1,x),
    Poly((x+a)**3-c2,x),
    Poly((x+b)**3-c2,x),
    Poly((a*x+b)**3-c1,x),
]

for i in range(len(tests)):
    for j in range(i+1,len(tests)):
        try:
            g = gcd(tests[i],tests[j])
            if g.degree()==1:
                m = -g.all_coeffs()[1]/g.all_coeffs()[0]
                print("candidate",m)
                check(int(m))
        except:
            pass

#grodno{571ll_4l1v3_bu7_g14d05_k3375_r3w5171ng_m35s4g35}