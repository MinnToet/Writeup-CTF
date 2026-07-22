from pathlib import Path
from encoder import keystream, xor_bytes

hex_text = Path('ciphertext.txt').read_text().strip()
ct = bytes.fromhex(hex_text)
target = b'grodno{'
print('ciphertext length', len(ct))
for seed in range(1 << 20):
    pt = xor_bytes(ct, keystream(seed, len(ct)))
    if pt.startswith(target):
        print('seed', seed)
        print(pt.decode('latin1'))
        break
else:
    print('not found')
