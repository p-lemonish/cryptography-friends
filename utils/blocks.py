from collections import Counter

def chunk_blocks(data: bytes, block_size: int) -> list:
    return [data[i:i+block_size] for i in range(0, len(data), block_size)]

def transpose_blocks(blocks: list, keysize: int) -> list:
    cols = [[] for _ in range(keysize)]
    for block in blocks:
        for i in range(keysize):
            if i < len(block):
                cols[i].append(block[i])
    return cols

def has_duplicate_blocks(ciphertext: bytes, block_size: int = 16) -> bool:
    """ 
    Used in S1C8, detecting if a large ciphertext has duplicate encrypted
    blocks, means it could be encrypted with AES ECB 
    """
    blocks = chunk_blocks(ciphertext, block_size)
    counts = Counter(blocks)
    for _, count in counts.most_common(1):
        if count > 1:
            return True
    return False
