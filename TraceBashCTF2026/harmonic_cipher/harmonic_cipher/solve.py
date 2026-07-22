import hashlib
import itertools
import struct
import base64

from pathlib import Path

import numpy as np
import soundfile as sf

from Crypto.Cipher import AES
from Crypto.Cipher import ARC4
from Crypto.Cipher import ChaCha20

from Crypto.Protocol.KDF import HKDF
from Crypto.Protocol.KDF import PBKDF2

############################################################

FLAG_PREFIXES = [
    b"TBCTF{",
    b"flag{",
    b"FLAG{",
    b"ctf{",
]

############################################################

cipher = Path("ciphertext.bin").read_bytes()

############################################################

audio, sr = sf.read("melody.wav")

if len(audio.shape) > 1:
    audio = audio[:,0]

############################################################

NOTES = [
    "A",
    "B",
    "C",
    "D",
    "E",
    "F",
    "G",
    "A",
]

MIDI = [
    69,
    71,
    72,
    74,
    76,
    77,
    79,
    81,
]

FREQ = [
    440,
    494,
    523,
    587,
    659,
    698,
    784,
    880,
]

############################################################

def looks_like_flag(data):

    for p in FLAG_PREFIXES:
        if p in data:
            return True

    return False

############################################################

def report(name,data):

    print("="*60)
    print(name)
    print(data)

############################################################

def xor(data,key):

    out = bytearray()

    for i,b in enumerate(data):
        out.append(b ^ key[i % len(key)])

    return bytes(out)

############################################################

def aes_modes(key):

    out=[]

    k16=hashlib.md5(key).digest()
    k24=hashlib.sha224(key).digest()[:24]
    k32=hashlib.sha256(key).digest()

    keys=[k16,k24,k32]

    for k in keys:

        try:
            pt=AES.new(k,AES.MODE_ECB).decrypt(cipher)
            out.append(("ECB",pt))
        except:
            pass

        try:
            pt=AES.new(
                k,
                AES.MODE_CBC,
                iv=b"\x00"*16
            ).decrypt(cipher)
            out.append(("CBC",pt))
        except:
            pass

        try:
            nonce=b"\x00"*8

            pt=AES.new(
                k,
                AES.MODE_CTR,
                nonce=nonce
            ).decrypt(cipher)

            out.append(("CTR",pt))
        except:
            pass

    return out

############################################################

def rc4(key):

    try:
        return ARC4.new(key).decrypt(cipher)
    except:
        return b""

############################################################

def chacha(key):

    try:

        k=hashlib.sha256(key).digest()

        nonce=b"\x00"*12

        return ChaCha20.new(
            key=k,
            nonce=nonce
        ).decrypt(cipher)

    except:
        return b""
    
############################################################

def generate_candidates():

    cands=[]

    # note names

    cands.append("".join(NOTES).encode())
    cands.append(" ".join(NOTES).encode())
    cands.append(",".join(NOTES).encode())
    cands.append("-".join(NOTES).encode())

    ########################################################

    # midi

    cands.append(bytes(MIDI))

    cands.append(
        " ".join(map(str,MIDI)).encode()
    )

    cands.append(
        ",".join(map(str,MIDI)).encode()
    )

    ########################################################

    # frequency

    cands.append(bytes([x & 0xff for x in FREQ]))

    cands.append(
        " ".join(map(str,FREQ)).encode()
    )

    cands.append(
        ",".join(map(str,FREQ)).encode()
    )

    ########################################################

    # intervals

    interval=[FREQ[i+1]-FREQ[i] for i in range(len(FREQ)-1)]

    cands.append(bytes([x & 0xff for x in interval]))

    cands.append(
        " ".join(map(str,interval)).encode()
    )

    ########################################################

    # raw little endian

    raw=b""

    for x in FREQ:
        raw+=struct.pack("<H",x)

    cands.append(raw)

    raw=b""

    for x in MIDI:
        raw+=struct.pack("<H",x)

    cands.append(raw)

    ########################################################

    # ascii list

    cands.append(str(MIDI).encode())
    cands.append(str(FREQ).encode())

    ########################################################

    # hex

    cands.append(bytes(MIDI).hex().encode())

    cands.append(raw.hex().encode())

    ########################################################

    # base64

    cands.append(base64.b64encode(bytes(MIDI)))
    cands.append(base64.b64encode(raw))

    ########################################################

    # reverse

    cands.append(bytes(MIDI[::-1]))
    cands.append(bytes([x & 0xff for x in FREQ[::-1]]))

    ########################################################

    # duplicate

    cands.append(bytes(MIDI)*2)
    cands.append(raw*2)

    ########################################################

    # cyclic

    for k in range(1,len(MIDI)):

        x=MIDI[k:]+MIDI[:k]

        cands.append(bytes(x))

    ########################################################

    return cands


############################################################

def extra_candidates():

    out = []

    ########################################################
    # Frequencies as floats

    raw = b""

    for f in FREQ:
        raw += struct.pack("<f", float(f))

    out.append(raw)

    ########################################################
    # Frequencies as doubles

    raw = b""

    for f in FREQ:
        raw += struct.pack("<d", float(f))

    out.append(raw)

    ########################################################
    # Big endian

    raw = b""

    for f in FREQ:
        raw += struct.pack(">H", f)

    out.append(raw)

    ########################################################

    raw = b""

    for m in MIDI:
        raw += struct.pack(">H", m)

    out.append(raw)

    ########################################################

    out.append(bytes(interval & 0xff for interval in np.diff(MIDI)))

    ########################################################

    out.append(hashlib.sha256(audio.tobytes()).digest())

    out.append(hashlib.md5(audio.tobytes()).digest())

    ########################################################

    return out
############################################################

def hash_expand(key):

    out=[]

    out.append(key)

    out.append(hashlib.md5(key).digest())
    out.append(hashlib.sha1(key).digest())
    out.append(hashlib.sha224(key).digest())
    out.append(hashlib.sha256(key).digest())
    out.append(hashlib.sha384(key).digest())
    out.append(hashlib.sha512(key).digest())

    out.append(hashlib.blake2b(key).digest())
    out.append(hashlib.blake2s(key).digest())

    ########################################################

    try:

        out.append(
            PBKDF2(
                key,
                b"salt",
                dkLen=32,
                count=1000
            )
        )

    except:
        pass

    ########################################################

    try:

        out.append(
            HKDF(
                master=key,
                key_len=32,
                salt=b"",
                hashmod=hashlib.sha256
            )
        )

    except:
        pass

    ########################################################

    uniq=[]

    seen=set()

    for k in out:

        if k not in seen:
            uniq.append(k)
            seen.add(k)

    return uniq

############################################################

def test_plain(name, pt):

    if not pt:
        return

    if looks_like_flag(pt):
        report(name, pt)
        raise SystemExit

    try:
        txt = pt.decode()

        if "TBCTF{" in txt:
            report(name, txt)
            raise SystemExit

    except:
        pass


############################################################

def try_xor(key):

    pt = xor(cipher, key)

    test_plain("XOR", pt)


############################################################

def try_rc4(key):

    pt = rc4(key)

    test_plain("RC4", pt)


############################################################

def try_chacha(key):

    pt = chacha(key)

    test_plain("ChaCha20", pt)


############################################################

def try_aes(key):

    for mode, pt in aes_modes(key):

        test_plain("AES-"+mode, pt)


############################################################

def rolling_xor():

    for seed in range(256):

        out = bytearray()

        k = seed

        for b in cipher:

            x = b ^ k

            out.append(x)

            k = (k + 1) & 0xff

        test_plain(f"Rolling XOR {seed}", bytes(out))


############################################################

def single_byte():

    for k in range(256):

        pt = bytes(c ^ k for c in cipher)

        test_plain(f"Single XOR {k}", pt)


############################################################

def repeating_patterns():

    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    for l in range(1, 9):

        for key in itertools.product(alphabet, repeat=l):

            key = bytes(key)

            pt = xor(cipher, key)

            if looks_like_flag(pt):

                report("Pattern XOR", pt)
                raise SystemExit
            
############################################################

def brute():

    print("[+] Generating candidate keys...")

    candidates = generate_candidates()
    candidates.extend(extra_candidates())

    print(f"[+] Base candidates: {len(candidates)}")

    total = 0

    for idx, base in enumerate(candidates):

        print(f"[{idx+1}/{len(candidates)}] {base[:40]!r}")

        keys = hash_expand(base)

        for key in keys:

            total += 1

            try:
                try_xor(key)
            except:
                pass

            try:
                try_rc4(key)
            except:
                pass

            try:
                try_chacha(key)
            except:
                pass

            try:
                try_aes(key)
            except:
                pass

    print(f"[+] Tried {total} derived keys")

    ########################################################

    print("[+] Trying single-byte XOR...")
    single_byte()

    ########################################################

    print("[+] Trying rolling XOR...")
    rolling_xor()

    ########################################################

    print("[+] Trying repeating XOR patterns...")
    repeating_patterns()

    print()
    print("[-] No flag found.")

############################################################

if __name__ == "__main__":

    print("=" * 60)
    print(" Harmonic Cipher Bruteforce Framework")
    print("=" * 60)

    brute()