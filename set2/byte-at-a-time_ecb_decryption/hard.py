"""
Byte-at-a-time ECB decryption (Harder)

Take your oracle function from #12. Now generate a random count of random bytes
and prepend this string to every plaintext. You are now doing:

AES-128-ECB(random-prefix || attacker-controlled || target-bytes, random-key)
Same goal: decrypt the target-bytes.

Stop and think for a second.

What's harder than challenge #12 about doing this? How would you overcome that
obstacle? The hint is: you're using all the tools you already have; no crazy
math is required.

Think "STIMULUS" and "RESPONSE".
"""

import base64
import os
import secrets

from utils.aes import decrypt_ECB, encrypt_ECB, generate_random_aes_key
from utils.padding import add_padding, remove_padding
from utils.analysis import xxd


def r_count_r_bytes() -> bytes:
    n = secrets.randbelow(100) + 1
    data = os.urandom(n)
    return data


key = generate_random_aes_key()
random_data = r_count_r_bytes()  # gen once! use everywhere
# print(f"len(random_data): {len(random_data)}")


def encryption_oracle_harder(inputBytes: bytes, bs: int = 16) -> bytes:
    """
    Encryption oracle that holds in it a secret. It will encrypt using ECB.
    Give the oracle input bytes and it will append the secret after them, task
    is to use the input bytes to figure out what the secret is.

    Harder: it will also prepend with random data in front.
    """
    global random_data
    global key
    secret_b64 = """Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg
    aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq
    dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg
    YnkK"""
    secret = base64.b64decode(secret_b64)
    paddable = random_data + inputBytes + secret
    # print(f"paddable: {xxd(paddable)}")
    pBytes = add_padding(paddable, bs)
    enc = encrypt_ECB(pBytes, key)
    return enc


def detect_block_size(enc: bytes) -> int:
    prev_len = len(enc)
    i = 1
    while True:
        my_str = b"B" * i
        enc_att = encryption_oracle_harder(my_str)
        cur_len = len(enc_att)
        if cur_len != prev_len:
            detected_block_size = cur_len - prev_len
            return detected_block_size
        prev_len = cur_len
        i += 1


def find_repeated_ecb(vuln_enc: bytes, bs: int) -> list[int]:
    start, end = 0, 0
    for i in range(len(vuln_enc) // bs):
        if vuln_enc[bs * i : bs * (i + 1)] == vuln_enc[bs * (i + 1) : bs * (i + 2)]:
            if start == 0:
                start = i
            end = i + 1
    return [start, end]


def find_secret(bs: int) -> list[int]:
    """
    Harder: put X * bs of padding, find repeating AES ECB pattern. Keep
    adding padding + 1 until the next block is also similar to AES ECB pattern,
    then we know that the next byte belongs to the secret. Can use this
    knowledge to find the size of the secret, knowing that it goes from that
    byte to the end.
    """
    pad_len_start = 3 * bs
    payload_vuln = b"A" * pad_len_start
    vuln_enc = encryption_oracle_harder(payload_vuln)
    _, end = find_repeated_ecb(vuln_enc, bs)
    """
    print(f"vuln_enc: {xxd(vuln_enc)}")
    print(f"found repeated patterns at lines: {start}, {end}")
    print("increasing padding 1 by 1 until end changes...")
    """
    added = 0
    while True:
        payload_vuln += b"A"
        added += 1
        vuln_enc_attack = encryption_oracle_harder(payload_vuln)
        _, end_attack = find_repeated_ecb(vuln_enc_attack, bs)
        if end != end_attack:
            secret_start = (end_attack + 1) * bs
            random_end = secret_start - len(payload_vuln)
            """
            print(f"vuln_enc_attack: {xxd(vuln_enc_attack)}")
            print(f"added {added} padding to get next line of repeated bytes")
            print(f"so secret should start at position {secret_start}?")
            print(f"first byte of secret_enc:{hex(vuln_enc_attack[secret_start])}")
            print(f"test decrypt:\n{decrypt_ECB(vuln_enc_attack[secret_start:], key)}")
            print(f"len(payload_vuln): {len(payload_vuln)}")
            print(
                f"so (encrypted) random bytes should be{xxd(vuln_enc_attack[:random_end])}"
            )
            print(f"(encrypted) random bytes len {len(vuln_enc_attack[:random_end])}")
            print(f"real random bytes: {random_data}")
            print(f"real random bytes len: {len(random_data)}")
            """
            break
    len_random_data = len(vuln_enc_attack[:random_end])
    len_payload = len(payload_vuln)
    return [len_payload, len_random_data]


def find_letter(
    bs: int,
    known_letters: list[bytes],
    padding_size: int,
    random_data_size: int,
) -> bytes:
    known = b"".join(known_letters)
    pad_len = (padding_size - 1) - (len(known) % bs)
    payload_vuln = b"A" * pad_len
    vuln_enc = encryption_oracle_harder(payload_vuln)

    block_index = len(known) // bs
    last_block_of_padding = random_data_size + padding_size - bs
    start = last_block_of_padding + block_index * bs
    end = start + bs

    target = vuln_enc[start:end]
    base = payload_vuln + known
    for c in range(256):
        payload_test = base + bytes([c])
        test_enc = encryption_oracle_harder(payload_test)
        if target == test_enc[start:end]:
            return bytes([c])
    return b""


enc = encryption_oracle_harder(b"")
bs = detect_block_size(enc)

"""
print(f"enc: {xxd(enc)}")
print(f"len(enc): {len(enc)}")  # this has to be part of the solution
print(f"bs: {bs}")
"""

"""
Harder: We can abuse ECB's non-randomness when encrypting repeated blocks,
so we use a large enough payload so that it's visible where repeated 16 byte
blocks are encrypted. This way it will be possible to find where the random
prefix ends.
"""
padding_size, random_data_size = find_secret(bs)

found_letters: list[bytes] = []
while True:
    letter = find_letter(bs, found_letters, padding_size, random_data_size)
    if letter == b"":
        break
    found_letters.append(letter)

padded_text = b"".join(found_letters)
# print(padded_text)
print(remove_padding(padded_text))

# len: 138. b"Rollin' in my 5.0\nWith my rag-top down so my hair can blow\nThe girlies on standby waving just to say hi\nDid you stop? No, I just drove by\n"
