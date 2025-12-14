import base64 as b
from Cryptodome.Cipher import AES

cipher_b64 = open("7.txt").read().strip()
input_decoded = b.b64decode(cipher_b64)
key = b"YELLOW SUBMARINE"

cipher = AES.new(key, AES.MODE_ECB)
output = cipher.decrypt(input_decoded)

print(output.decode("utf-8"))
