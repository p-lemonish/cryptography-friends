"""
CBC bitflipping attacks

Generate a random AES key.

Combine your padding code and CBC code to write two functions.

The first function should take an arbitrary input string, prepend the string:

"comment1=cooking%20MCs;userdata="
.. and append the string:

";comment2=%20like%20a%20pound%20of%20bacon"
The function should quote out the ";" and "=" characters.

The function should then pad out the input to the 16-byte AES block length and
encrypt it under the random AES key.

The second function should decrypt the string and look for the characters
";admin=true;" (or, equivalently, decrypt, split the string on ";", convert each
resulting string into 2-tuples, and look for the "admin" tuple).

Return true or false based on whether the string exists.

If you've written the first function properly, it should not be possible to
provide user input to it that will generate the string the second function is
looking for. We'll have to break the crypto to do that.

Instead, modify the ciphertext (without knowledge of the AES key) to accomplish
this.

You're relying on the fact that in CBC mode, a 1-bit error in a ciphertext block:
- Completely scrambles the block the error occurs in
- Produces the identical 1-bit error(/edit) in the next ciphertext block.

Stop and think for a second.
Q: Before you implement this attack, answer this question: why does CBC mode
have this property?
A: In CBC, the cipher of the previous block is used as a key to XOR the next
block.
"""

from utils.aes import decrypt_CBC, encrypt_CBC, generate_random_aes_key
from utils.padding import add_padding
from utils.analysis import xxd

bs = 16
key = generate_random_aes_key()
iv = bytes(bs)
comment1 = "comment1=cooking%20MCs;userdata="
comment2 = ";comment2=%20like%20a%20pound%20of%20bacon"

"""
I'm thinking the idea in this task is to understand that we have a cbc oracle,
which will output enc to us as attackers. We see enc and know that it will be
checked via is_malicious afterwards. We have an angle here to flip any bit of
enc, and want to specifically attack the quotes around ; and = so that we can
get is_malicious to print True. So main point here is to attack enc between
cbc_oracle and is_malicious. No attacks on input bytes or anything else.
"""


def cbc_oracle(arb_str: str) -> bytes:
    full = comment1 + arb_str + comment2
    copy = ""
    for c in full:
        if c == ";":
            copy += "';'"
        elif c == "=":
            copy += "'='"
        else:
            copy += c
    copy_bytes = copy.encode()
    # print(f"copy_bytes: {xxd(copy_bytes)}")
    copy_b_pad = add_padding(copy_bytes, bs)
    copy_enc = encrypt_CBC(copy_b_pad, key, iv, bs)
    return copy_enc


def is_malicious(enc: bytes) -> bool:
    find_me = ";admin=true;"
    enc_decrypt = decrypt_CBC(enc, key, iv, bs)
    # print(f"enc_decrypt: {xxd(enc_decrypt)}")
    return str(enc_decrypt).__contains__(find_me)


def modify_enc(vuln_enc: bytes, pos_to_flip: list[int]) -> bytes:
    copy_enc = b""
    for i in range(len(vuln_enc)):
        c = vuln_enc[i]
        if i in pos_to_flip:
            mod_c = c ^ 0x01
            copy_enc += bytes([mod_c])
        else:
            copy_enc += bytes([c])
    return copy_enc


def sanitized_bytes_amount(arb_str: str) -> int:
    """
    Used for determining how many ' are added by the oracle to escape dangerous
    characters.
    """
    amt = 0
    for c in arb_str:
        if c == ";":
            amt += 1
        elif c == "=":
            amt += 1
    return amt


prefix_len = len(comment1) + sanitized_bytes_amount(comment1) * 2
padding_to_add = (bs - (prefix_len % bs)) % bs
payload_str = "A" * padding_to_add + ":admin<true:"
rel_pos = prefix_len + padding_to_add - bs
pos_to_flip = [x + rel_pos for x in [0, 6, 11]]
vuln_enc = cbc_oracle(payload_str)
modified_enc = modify_enc(vuln_enc, pos_to_flip)
print(is_malicious(modified_enc))


"""
key = b"1234567890abcdef"
arb_admin_str = 30 * "A" + ":admin<true:"
# Pick : and < because they're 1 byte off from ; and =, so we can skip the
# sanitizer and with 1 byte offset change get : to flip to ; and < to =.

arb_admin_str_first = cbc_oracle(arb_admin_str)
print(f"arb_admin_str_first: {xxd(arb_admin_str_first)}")

# copy_bytes: 
# 63 6f 6d 6d 65 6e 74 31 27 3d 27 63 6f 6f 6b 69   comment1'='cooki
# 6e 67 25 32 30 4d 43 73 27 3b 27 75 73 65 72 64   ng%20MCs';'userd
# 61 74 61 27 3d 27 41 41 41 41 41 41 41 41 41 41   ata'='AAAAAAAAAA
# 41 41 41 41 __ 41 41 41 41 41 __ 41 41 41 41 __   AAAAAAAAAAAAAAAA
# 41 41 41 41 3a 61 64 6d 69 6e 3c 74 72 75 65 3a   AAAA:admin<true:
# 27 3b 27 63 6f 6d 6d 65 6e 74 32 27 3d 27 25 32   ';'comment2'='%2
# 30 6c 69 6b 65 25 32 30 61 25 32 30 70 6f 75 6e   0like%20a%20poun
# 64 25 32 30 6f 66 25 32 30 62 61 63 6f 6e         d%20of%20bacon

# Marked bytes that we need to change with __ above. Those will be used to change
# the bytes (3a, 3c, 3a respectively) below.

# arb_admin_str_first: 
# a3 0b 06 38 6e 9c c1 79 10 2a d4 72 3a e9 b9 c8   ...8n..y.*.r:...
# f8 1d dd 0b 95 7c 07 51 09 6f 53 a7 c9 86 38 75   .....|.Q.oS...8u
# e0 2a f0 a2 dd 2a 5a f0 63 9f 57 3c d7 12 15 c9   .*...*Z.c.W<....
# da 1c f5 da 38 c8 5c 44 47 c9 c1 17 62 24 76 aa   ....8.\DG...b$v.
# a8 88 e9 f8 e1 7f 91 62 e7 4f 12 16 56 86 46 a4   .......b.O..V.F.
# 5d db f2 d1 a8 5b ed 4e f1 33 ad 92 f2 49 c2 7f   ]....[.N.3...I..
# 1d 2e 77 d6 c4 ce 6d 77 41 b3 92 af fb 64 94 dd   ..w...mwA....d..
# 2e 86 39 34 87 44 e5 12 93 ea e2 95 18 58 16 82   ..94.D.......X..

# >>> hex(0xaa ^ 0x01)
# '0xab'
# >>> hex(0x38 ^ 0x01)
# '0x39'
# >>> hex(0xc1 ^ 0x01)
# '0xc0'

# In CBC mode, decryption of block i works as:
#
#   P_i = D_K(C_i) ^ C_{i-1}
#
# where:
#   P_i     = plaintext block i (the decrypted output)
#   C_i     = ciphertext block i
#   C_{i-1} = previous ciphertext block (or the IV for i = 0)
#   D_K(.)  = AES block decryption with secret key K
#
# Because C_{i-1} is XORed *after* decryption, flipping a bit in C_{i-1}
# flips the same bit in the resulting plaintext block P_i.
#
# Therefore, applying:
#   C_{i-1}[j] ^= 0x01
# causes:
#   P_i[j] ^= 0x01
#
# This allows us to deterministically transform ASCII characters such as:
#   ':' (0x3a) -> ';' (0x3b)
#   '<' (0x3c) -> '=' (0x3d)
# in the decrypted plaintext without knowing the AES key.

# So this row:
# da 1c f5 da 38 c8 5c 44 47 c9 c1 17 62 24 76 aa   ....8.\DG...b$v.
# into:
# da 1c f5 da 39 c8 5c 44 47 c9 c0 17 62 24 76 ab   ....8.\DG...b$v.
# -- -- -- -- -^ -- -- -- -- -- -^ -- -- -- -- -^


payload = b"\xda\x1c\xf5\xda\x39\xc8\x5c\x44\x47\xc9\xc0\x17\x62\x24\x76\xab"
arb_admin_str_first_copy = arb_admin_str_first[:48] + payload + arb_admin_str_first[64:]
print(f"arb_admin_str_first_copy: {xxd(arb_admin_str_first_copy)}")
arb_admin_str_second = is_malicious(arb_admin_str_first_copy)
print(arb_admin_str_second)
# prints is_malicious -> True.
"""
