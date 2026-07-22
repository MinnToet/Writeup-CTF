import json
import binascii
import itertools
import re
from pathlib import Path

BASE = Path(__file__).parent


def parse_metadata(metadata):
    header = metadata['format'][0]
    fields = []
    for line in metadata['format'][1:]:
        name, width = line.split('=', 1)
        fields.append((name, int(width), f'{name}='))
    return header, fields


def build_positions(header, fields):
    positions = []
    offset = 0
    header_bytes = header.encode('utf-8')
    positions.append(('header', offset, len(header_bytes), header_bytes))
    offset += len(header_bytes) + 1
    for name, width, prefix in fields:
        prefix_bytes = prefix.encode('utf-8')
        positions.append((f'{name}_prefix', offset, len(prefix_bytes), prefix_bytes))
        offset += len(prefix_bytes)
        positions.append((name, offset, width, None))
        offset += width
        positions.append((f'{name}_nl', offset, 1, b'\n'))
        offset += 1
    return positions


def pad_value(value, width):
    data = value.encode('utf-8')
    if len(data) > width:
        raise ValueError(f'Value too long for width {width}: {value}')
    return data + b' ' * (width - len(data))


def assign_values(field_name, width, values, ciphertexts, start):
    record_ks = []
    for c in ciphertexts:
        record_ks.append({
            value: bytes(c[start:start + width][i] ^ pad_value(value, width)[i] for i in range(width))
            for value in values
        })

    solutions = []
    for perm in itertools.permutations(values):
        ks = record_ks[0][perm[0]]
        if all(record_ks[r][perm[r]] == ks for r in range(len(ciphertexts))):
            solutions.append((perm, ks))

    if not solutions:
        raise ValueError(f'No assignment found for field {field_name}')
    if len(solutions) > 1:
        raise ValueError(f'Ambiguous assignment for field {field_name}: {len(solutions)} solutions')
    return list(solutions[0][0]), solutions[0][1]


def derive_keystream(c0, positions, assignments):
    ks = bytearray(len(c0))
    for name, start, length, static in positions:
        if static is not None:
            for i in range(length):
                ks[start + i] = c0[start + i] ^ static[i]
        elif name.endswith('_nl'):
            ks[start] = c0[start] ^ 0x0A
        else:
            value = assignments[name][0]
            padding = pad_value(value, length)
            for i in range(length):
                ks[start + i] = c0[start + i] ^ padding[i]
    return bytes(ks)


def decrypt(ct, keystream):
    return bytes(ct[i] ^ keystream[i] for i in range(len(ct)))


def main():
    metadata = json.loads((BASE / 'metadata.json').read_text())
    catalog = json.loads((BASE / 'catalog.json').read_text())
    known_records = json.loads((BASE / 'known_archives.json').read_text())
    secret_hex = (BASE / 'secret_archive.hex').read_text().strip()

    header, fields = parse_metadata(metadata)
    positions = build_positions(header, fields)
    ciphertexts = [binascii.unhexlify(record['ciphertext_hex']) for record in known_records]
    secret_ct = binascii.unhexlify(secret_hex)

    assignments = {}
    for name, width, prefix in fields:
        start = next(start for n, start, length, static in positions if n == name)
        values = list(catalog[name])
        perm, ks = assign_values(name, width, values, ciphertexts, start)
        assignments[name] = perm

    keystream = derive_keystream(ciphertexts[0], positions, assignments)
    plaintext = decrypt(secret_ct, keystream).decode('utf-8', errors='replace')

    print(plaintext)
    match = re.search(r'grodno\{[^}]+\}', plaintext)
    if match:
        print('\nFLAG:', match.group(0))
    else:
        print('\nFLAG not found in decrypted plaintext')


if __name__ == '__main__':
    main()
#grodno{c0mp4n10n_cub3_7h15_15_57r1c7ly_4_m4ny_71m3_p4d}