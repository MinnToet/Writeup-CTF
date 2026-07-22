
import binascii
import json
from collections import defaultdict
from pathlib import Path


def load_packet(path: Path) -> bytes:
    data = path.read_text().strip()
    if len(data) % 2 != 0:
        raise ValueError('packet.hex must contain an even number of hex digits')
    return binascii.unhexlify(data)


def load_timing_trace(path: Path):
    return json.loads(path.read_text())


def recover_plaintext(packet: bytes, trace: list[dict]) -> bytes:
    if len(packet) < 32 or len(packet) % 16 != 0:
        raise ValueError('packet data must be a multiple of 16 bytes and include a 16-byte IV')

    iv = packet[:16]
    ciphertext = [packet[16 + i * 16 : 16 + (i + 1) * 16] for i in range((len(packet) - 16) // 16)]
    best_guess = defaultdict(lambda: defaultdict(lambda: 0))

    for entry in trace:
        block = entry['block']
        pad = entry['pad']
        guess = entry['guess']
        elapsed = entry['elapsed_ns']
        if elapsed > best_guess[block][pad][1] if isinstance(best_guess[block][pad], tuple) else True:
            best_guess[block][pad] = (guess, elapsed)

    plaintext = bytearray()
    for block_index, cipher_block in enumerate(ciphertext, start=1):
        prev_block = iv if block_index == 1 else ciphertext[block_index - 2]
        plain_block = bytearray(16)

        for pad in range(1, 17):
            if pad not in best_guess[block_index]:
                raise ValueError(f'missing timing data for block={block_index} pad={pad}')
            guess = best_guess[block_index][pad][0]
            position = 16 - pad
            plain_block[position] = guess ^ prev_block[position] ^ pad

        plaintext.extend(plain_block)

    return bytes(plaintext)


def remove_pkcs7_padding(data: bytes) -> bytes:
    if not data:
        return data
    pad_len = data[-1]
    if 1 <= pad_len <= 16 and data.endswith(bytes([pad_len]) * pad_len):
        return data[:-pad_len]
    return data


def main() -> None:
    base = Path(__file__).resolve().parent
    packet_path = base / 'packet.hex'
    trace_path = base / 'timing_trace.json'

    packet = load_packet(packet_path)
    trace = load_timing_trace(trace_path)
    plaintext = recover_plaintext(packet, trace)
    plaintext = remove_pkcs7_padding(plaintext)

    try:
        text = plaintext.decode('utf-8')
    except UnicodeDecodeError:
        text = plaintext.decode('latin-1')

    print(text)


if __name__ == '__main__':
    main()
#grodno{n3ur070x1n_d14gn0571c5_l34k_7hr0ugh_71m1ng_4l0n3}