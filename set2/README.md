# Crypto Challenge Set 2
Source: https://cryptopals.com/sets/2

## 2.9 Implement PKCS#7 padding
PKCS #7 is a standard syntax for storing signed and/or encrypted data.[^1]

Here, it's used for padding each block to be the same size as all the other
blocks. So practically, we take a bit of text, check it against the given block
size, which I think should be the given key's length. Then we split the text
into these blocks. The padding will fill the rest of the space between text and
key and the padding will be in bytes that show how many bytes there is padding
of. For example, if there's 3 bytes of padding, then all those 3 padding bytes
will be `0x03`.

If the text size equals block size, such as in the case of
```
key: "YELLOW SUBMARINE"
txt: "Quick brown fox!"
len: 16 bytes
```

Then the text shall be padded for 16 additional bytes. So in this case
```
txt: "Quick brown fox!"
pad: "Quick brown fox!\x10\x10\x10..." <- len 32 bytes
```

This additional padding is made so that it's clear in every case that where the
padding starts and ends.

## 2.10 Implement CBC mode
Here the point seems to be to create CBC mode by using the ECB mode we created
in the earlier set.

![](images/ecb_cbc.png)

([Image source](https://upload.wikimedia.org/wikipedia/commons/thumb/e/ef/BlockCipherModesofOperation.svg/2560px-BlockCipherModesofOperation.svg.png))

Looking at the above image, it's visible that something new is happening. An
initialization vector is introduced, because it seems like CBC usually wants to
XOR a block of plaintext and it's previous plaintext's ciphertext, but for the
first block there is no previous ciphertext. The IV is thus something made up
which is the same size as all other blocks, used for XOR'ing the first block of
plaintext.

After the XOR is done, it looks like a normal ECB operation is done, which
outputs the ciphertext, which will be then input to the next plaintext block's
XOR.

So to implement CBC encryption, we need to:
1) Take a complete plaintext message
2) Pad it to align with block size
3) Split it into key size blocks
4) Define IV
5) XOR first block with IV
6) ECB encrypt a la set 1
7) Take the output ciphertext
8) XOR the previous ciphertext block with the next block of plaintext
9) Go to step 6 until encrypted everything.

And then, to decrypt CBC, we need to:
1) Take a complete ciphertext message
    1) Assume known IV and key
2) Split it into block-size blocks
3) ECB decrypt first block a la set 1
4) XOR decrypted block with IV to get plaintext
5) ECB decrypt next block a la set 1
6) XOR decrypted block with ciphertext of previous block to get plaintext
7) Go to step 5 until decrypted everything.

## 2.11 An ECB/CBC detection oracle
## 2.12 Byte-at-a-time ECB decryption (Simple)
## 2.13 ECB cut-and-paste
## 2.14 Byte-at-a-time ECB decryption (Harder)
## 2.15 PKCS#7 padding validation
## 2.16 CBC bitflipping attacks

## Citations
[^1]: https://en.wikipedia.org/wiki/PKCS_7
