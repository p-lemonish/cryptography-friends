from Cryptodome.Cipher import AES
from .xor import xor_bytes
from .padding import remove_padding

def encrypt_ECB(padded_plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    ciphertext = cipher.encrypt(padded_plaintext)
    return ciphertext

def decrypt_ECB(ciphertext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    padded_plaintext = cipher.decrypt(ciphertext)
    return padded_plaintext

def encrypt_CBC(padded_plaintext: bytes, key: bytes, iv: bytes, block_size: int = 16) -> bytes:
    block_total = len(padded_plaintext)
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

def decrypt_CBC(ciphertext: bytes, key: bytes, iv: bytes, block_size: int = 16) -> bytes:
    block_total = len(ciphertext)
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


