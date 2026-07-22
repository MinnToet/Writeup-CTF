from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from hashlib import sha256

p = 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031

iv = bytes.fromhex("fa919bb993a1befde685c90421595e27")
ct = bytes.fromhex(
"534c708e7dd75a1b7ada5cb512d16bb2"
"e8b6bf0df62b6f5e5df0e7e444fa4616"
"6426cb5a77d85b53032c3f959aeba907"
)

for shared in [1, p-1]:
    key = sha256(str(shared).encode()).digest()[:16]
    cipher = AES.new(key, AES.MODE_CBC, iv)

    try:
        pt = unpad(cipher.decrypt(ct), 16)
        print("shared =", shared)
        print(pt)
    except Exception:
        pass

#TBCTF{Sm4ll_Subgr0up_Att4cks_Ar3_D34dly}