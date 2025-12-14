''' Source: https://cryptopals.com/sets/2/challenges/9

Implement PKCS#7 padding A block cipher transforms a fixed-sized block (usually
8 or 16 bytes) of plaintext into ciphertext. But we almost never want to
transform a single block; we encrypt irregularly-sized messages.

One way we account for irregularly-sized messages is by padding, creating a
plaintext that is an even multiple of the blocksize. The most popular padding
scheme is called PKCS#7.

So: pad any block to a specific block length, by appending the number of bytes
of padding to the end of the block. For instance,

"YELLOW SUBMARINE" ... padded to 20 bytes would be:

"YELLOW SUBMARINE\x04\x04\x04\x04" '''

def add_padding(plaintext: bytes, block_length: int) -> bytes:
    plaintext_len = len(plaintext)
    padding = bytearray()
    dist_to_next_multiple = block_length - plaintext_len % block_length
    padding = bytes([dist_to_next_multiple]) * dist_to_next_multiple
    final = plaintext + padding
    return final

plaintext = "YELLOW SUBMARINE"
block_length = 16
padded = add_padding(plaintext.encode(), block_length)
print(padded)
print(len(padded))
