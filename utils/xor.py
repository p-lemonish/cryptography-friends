def xor_bytes(padded_plaintext: bytes, ciphertext: bytes) -> bytes:
    res = bytearray()
    for i in range(len(padded_plaintext)):
        res.append(padded_plaintext[i] ^ ciphertext[i])
    return bytes(res)

def repeating_key_xor(plaintext: bytes, key: bytes) -> bytes:
    output = bytearray()
    for i in range(len(plaintext)):
        output.append(plaintext[i] ^ key[i % len(key)])
    return bytes(output)

def crack_single_byte_xor(ciphertext: bytes, top_n: int = 1) -> list:
    from .analysis import score_english_text
    from collections import defaultdict

    outputs = defaultdict(list)
    for i in range(256):
        output = bytearray()
        for b in ciphertext:
            char_out = b ^ i
            output.append(char_out)
        points = score_english_text(bytes(output))
        outputs[points].append((i, bytes(output)))

    results = []
    for points in sorted(outputs.keys(), reverse=True)[:top_n]:
        for key, plaintext in outputs[points]:
            results.append((key, points, plaintext))
            if len(results) >= top_n:
                return results
    return results


