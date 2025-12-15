''' Implement CBC mode CBC mode is a block cipher mode that allows us to
encrypt irregularly-sized messages, despite the fact that a block cipher
natively only transforms individual blocks.

In CBC mode, each ciphertext block is added to the next plaintext block before
the next call to the cipher core.

The first plaintext block, which has no associated previous ciphertext block,
is added to a "fake 0th ciphertext block" called the initialization vector, or
IV.

Implement CBC mode by hand by taking the ECB function you wrote earlier, making
it encrypt instead of decrypt (verify this by decrypting whatever you encrypt
to test), and using your XOR function from the previous exercise to combine
them.

The file here is intelligible (somewhat) when CBC decrypted against "YELLOW
SUBMARINE" with an IV of all ASCII 0 (\x00\x00\x00 &c)

Don't cheat. Do not use OpenSSL's CBC code to do CBC mode, even to verify your
results. What's the point of even doing this stuff if you aren't going to learn
from it? '''

import base64 as b
from Cryptodome.Cipher import AES

def encrypt_ECB(padded_plaintext, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    ciphertext = cipher.encrypt(padded_plaintext)
    return ciphertext

def decrypt_ECB(ciphertext, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    padded_plaintext = cipher.decrypt(ciphertext)
    return padded_plaintext

def remove_padding(plaintext: bytes) -> bytes:
    padding_len = plaintext[-1]
    plaintext = plaintext[0:-padding_len]
    return plaintext

def add_padding(plaintext: bytes, block_size: int) -> bytes:
    plaintext_len = len(plaintext)
    padding = bytearray()
    dist_to_next_multiple = block_size - plaintext_len % block_size
    padding = bytes([dist_to_next_multiple]) * dist_to_next_multiple
    final = plaintext + padding
    return final

def xor_bytes(padded_plaintext, ciphertext: bytes) -> bytes:
    res = bytearray()
    for i in range(len(padded_plaintext)):
        res.append(padded_plaintext[i] ^ ciphertext[i])
    return bytes(res)

def encrypt_CBC(padded_plaintext, key, iv: bytes) -> bytes:
    block_total = len(padded_plaintext)
    global block_size 
    ciphertext = bytearray()
    for i in range(int(block_total/block_size)):
        p = padded_plaintext[i*block_size:(i+1)*block_size]
        if i == 0:
            p_xor = xor_bytes(p, iv)
        else:
            c = ciphertext[(i-1)*block_size:(i)*block_size]
            p_xor = xor_bytes(p, c)
        ciphertext += encrypt_ECB(p_xor, key)
    return bytes(ciphertext)

def decrypt_CBC(ciphertext, key, iv: bytes) -> bytes:
    block_total = len(ciphertext)
    global block_size
    plaintext = bytearray()
    total_blocks = int(block_total/block_size)
    for i in range(total_blocks):
        c = ciphertext[i*block_size:(i+1)*block_size]
        dec_c = decrypt_ECB(c, key)
        if 0 < i < total_blocks:
            prev_c = ciphertext[(i-1)*block_size:(i)*block_size]
            p_xor = xor_bytes(dec_c, prev_c)
            plaintext[i*block_size:(i+1)*block_size] = p_xor
        elif i == 0:
            p_xor = xor_bytes(dec_c, iv)
            plaintext[i*block_size:(i+1)*block_size] = p_xor
    plaintext = remove_padding(bytes(plaintext))
    return plaintext

ciphertext_b64 = open("chall.txt").read().strip()
ciphertext = b.b64decode(ciphertext_b64)
key = b"YELLOW SUBMARINE"
block_size = 16
iv = bytes(block_size)

print("==== testing CBC encryption ====")
plaintext = "Hello world! The quick brown fox jumps over the lazy dog."
p = plaintext.encode()
padded_plaintext = add_padding(p, block_size)
print(f"padded plaintext: {padded_plaintext}")
plaintext = remove_padding(padded_plaintext)
print(f"removed padding: {plaintext}")
cbc_ciphertext = encrypt_CBC(padded_plaintext, key, iv)
print(f"encrypted CBC: {cbc_ciphertext}")
print()

print("==== testing CBC decryption ====")
cbc_decrypted = decrypt_CBC(cbc_ciphertext, key, iv)
print(f"decrypted CBC (my plaintext): {cbc_decrypted}")
ciphertext_decrypted = decrypt_CBC(ciphertext, key, iv)
print(f"decrypted CBC (exercise): {ciphertext_decrypted}")
print()
