def remove_padding(plaintext: bytes) -> bytes:
    if validate_padding(plaintext):
        padding_len = plaintext[-1]
        plaintext = plaintext[0:-padding_len]
        return plaintext
    else:
        raise Exception("invalid padding")


def add_padding(plaintext: bytes, block_size: int) -> bytes:
    if validate_padding(plaintext):
        plaintext_len = len(plaintext)
        padding = bytearray()
        dist_to_next_multiple = block_size - plaintext_len % block_size
        padding = bytes([dist_to_next_multiple]) * dist_to_next_multiple
        final = plaintext + padding
        return final
    else:
        raise Exception("invalid padding")


def validate_padding(plaintext: bytes) -> bool:
    padding_len_b = plaintext[-1]
    padding_len = padding_len_b
    for i in range(1, padding_len + 1):
        if plaintext[-i] != padding_len_b:
            return False
    return True
