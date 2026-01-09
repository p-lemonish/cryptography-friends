"""
Byte-at-a-time ECB decryption (Simple)

Copy your oracle function to a new function that encrypts buffers under ECB mode
using a consistent but unknown key (for instance, assign a single random key,
once, to a global variable).

Now take that same function and have it append to the plaintext, BEFORE
ENCRYPTING, the following string:

Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg
aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq
dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg
YnkK

Spoiler alert.

Do not decode this string now. Don't do it.

Base64 decode the string before appending it. Do not base64 decode the string by
hand; make your code do it. The point is that you don't know its contents.

What you have now is a function that produces:

AES-128-ECB(your-string || unknown-string, random-key)

It turns out: you can decrypt "unknown-string" with repeated calls to the oracle
function!

Here's roughly how:

Feed identical bytes of your-string to the function 1 at a time --- start with 1
byte ("A"), then "AA", then "AAA" and so on. Discover the block size of the
cipher. You know it, but do this step anyway.

Detect that the function is using ECB. You already know, but do this step
anyways.

Knowing the block size, craft an input block that is exactly 1 byte short (for
instance, if the block size is 8 bytes, make "AAAAAAA"). Think about what the
oracle function is going to put in that last byte position.

Make a dictionary of every possible last byte by feeding different strings to
the oracle; for instance, "AAAAAAAA", "AAAAAAAB", "AAAAAAAC", remembering the
first block of each invocation.

Match the output of the one-byte-short input to one of the entries in your
dictionary. You've now discovered the first byte of unknown-string.

Repeat for the next byte.

Congratulations.

This is the first challenge we've given you whose solution will break real
crypto. Lots of people know that when you encrypt something in ECB mode, you can
see penguins through it. Not so many of them can decrypt the contents of those
ciphertexts, and now you can. If our experience is any guideline, this attack
will get you code execution in security tests about once a year.
"""

import base64

from utils.aes import encrypt_ECB, generate_random_aes_key
from utils.padding import add_padding, remove_padding


def encryption_oracle(inputBytes: bytes, key: bytes, block_size: int = 16) -> bytes:
    """
    Encryption oracle that holds in it a secret. It will encrypt using ECB.
    Give the oracle input bytes and it will append the secret after them, task
    is to use the input bytes to figure out what the secret is.
    """
    secret_b64 = """Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg
    aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq
    dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg
    YnkK"""
    secret = base64.b64decode(secret_b64)
    paddable = inputBytes + secret
    pBytes = add_padding(paddable, block_size)
    enc = encrypt_ECB(pBytes, key)
    return enc


def detect_block_size(enc: bytes) -> int:
    """
    Not sure what this is used for here, but we did it
    """
    prev_len = len(enc)
    i = 1
    while True:
        my_str = b"B" * i
        enc_att = encryption_oracle(my_str, key)
        cur_len = len(enc_att)
        if cur_len != prev_len:
            detected_block_size = cur_len - prev_len
            return detected_block_size
        prev_len = cur_len
        i += 1


def find_letter(key: bytes, block_size: int, known_letters: list[bytes]) -> bytes:
    """
    Make the vuln_enc with 1 smaller input bytes than detected size, let oracle
    pad the END of inputBytes = (payload + plain) so we can guess the byte between
    our payload and plaintext

    (assume block_size = 8, set payload as size 7)
    AAAAAAAHelloWorld_ <- padded from end (we don't see this)

    After this, if we start guessing the 8th byte, eventually
    payload = AAAAAAAH
    -> payload + secret = AAAAAAAH...
    Now we can see for ECB that the first 8 bytes match, so the first letter is
    H.

    To get the rest, we build the payload again but 1 less A.
    AAAAAAHelloWorld__ <- 2 bytes padding (we don't see this)

    Then guess the last letter again, knowing that the 2nd last is "H"
    -> test_payload = AAAAAAHe
    we test it against the 8 bytes of above
    """
    known = b"".join(known_letters)
    pad_len = (block_size - 1) - (len(known) % block_size)
    payload_vuln = b"A" * pad_len

    block_index = len(known) // block_size
    start = block_index * block_size
    end = start + block_size

    vuln_enc = encryption_oracle(payload_vuln, key)
    target = vuln_enc[start:end]
    base = payload_vuln + known
    for c in range(256):
        payload_test = base + bytes([c])
        test_enc = encryption_oracle(payload_test, key)
        if target == test_enc[start:end]:
            return bytes([c])
    return b""


key = generate_random_aes_key()
enc = encryption_oracle(b"", key)
block_size = detect_block_size(enc)
found_letters: list[bytes] = []
while True:
    letter = find_letter(key, block_size, found_letters)
    if letter == b"":
        break
    found_letters.append(letter)

padded_text = b"".join(found_letters)
print(remove_padding(padded_text))

# b"Rollin' in my 5.0\nWith my rag-top down so my hair can blow\nThe girlies on standby waving just to say hi\nDid you stop? No, I just drove by\n"
