ENGLISH_LETTER_FREQUENCY = {
    "E": 12.0,
    "T": 9.10,
    "A": 8.12,
    "O": 7.68,
    "I": 7.31,
    "N": 6.95,
    "S": 6.28,
    "R": 6.02,
    "H": 5.92,
    "D": 4.32,
    "L": 3.98,
    "U": 2.88,
    "C": 2.71,
    "M": 2.61,
    "F": 2.30,
    "Y": 2.11,
    "W": 2.09,
    "G": 2.03,
    "P": 1.82,
    "B": 1.49,
    "V": 1.11,
    "K": 0.69,
    "X": 0.17,
    "Q": 0.11,
    "J": 0.10,
    "Z": 0.07,
    "e": 12.0,
    "t": 9.10,
    "a": 8.12,
    "o": 7.68,
    "i": 7.31,
    "n": 6.95,
    "s": 6.28,
    "r": 6.02,
    "h": 5.92,
    "d": 4.32,
    "l": 3.98,
    "u": 2.88,
    "c": 2.71,
    "m": 2.61,
    "f": 2.30,
    "y": 2.11,
    "w": 2.09,
    "g": 2.03,
    "p": 1.82,
    "b": 1.49,
    "v": 1.11,
    "k": 0.69,
    "x": 0.17,
    "q": 0.11,
    "j": 0.10,
    "z": 0.07,
    " ": 15.0,
    ".": 0.5,
    ",": 0.5,
    "!": 0.5,
    "?": 0.5,
    "'": 0.5,
    "-": 0.5,
}


def hamming_distance(byte_str1: bytes, byte_str2: bytes):
    if len(byte_str1) != len(byte_str2):
        raise ValueError("Byte strings must be equal length")
    distance = 0
    for i in range(len(byte_str1)):
        xor_res = byte_str1[i] ^ byte_str2[i]
        bits = xor_res.bit_count()
        distance += bits
    return distance


def score_english_text(text: bytes) -> float:
    score = 0.0
    for byte in text:
        char = chr(byte)
        if char in ENGLISH_LETTER_FREQUENCY:
            score += ENGLISH_LETTER_FREQUENCY[char]
    return score


def find_key_size(
    ciphertext: bytes, min_size: int = 2, max_size: int = 41, top_n: int = 5
) -> list[int]:
    key_dist = {}
    for keysize in range(min_size, max_size):
        str1 = ciphertext[0:keysize]
        str2 = ciphertext[keysize : 2 * keysize]
        str3 = ciphertext[2 * keysize : 3 * keysize]
        str4 = ciphertext[3 * keysize : 4 * keysize]
        distances = [
            hamming_distance(str1, str2),
            hamming_distance(str1, str3),
            hamming_distance(str1, str4),
            hamming_distance(str2, str3),
            hamming_distance(str2, str4),
            hamming_distance(str3, str4),
        ]
        dist_avg = sum(distances) / len(distances)
        normalized = dist_avg / keysize
        key_dist[keysize] = normalized
    best = sorted(key_dist, key=lambda k: key_dist[k])[:top_n]
    return best


def xxd(data: bytes, width: int = 16) -> str:
    """
    Return an xxd‑style hex dump with a printable ASCII column.
    Each line shows:
      - offset (optional)
      - hex bytes, width bytes per line
      - ASCII representation: printable characters as‑is, others as '.'
    """
    lines: list[str] = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        if i == 0:
            line = f"\n{hex_part:<{width * 3}}  {ascii_part}"
        else:
            line = f"{hex_part:<{width * 3}}  {ascii_part}"
        lines.append(line)
    return "\n".join(lines)
