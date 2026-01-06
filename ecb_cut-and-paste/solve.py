"""
ECB cut-and-paste
Write a k=v parsing routine, as if for a structured cookie. The routine should
take:

foo=bar&baz=qux&zap=zazzle
... and produce:

{
  foo: 'bar',
  baz: 'qux',
  zap: 'zazzle'
}

(you know, the object; I don't care if you convert it to JSON).

Now write a function that encodes a user profile in that format, given an email
address. You should have something like:

profile_for("foo@bar.com")
... and it should produce:

{
  email: 'foo@bar.com',
  uid: 10,
  role: 'user'
}
... encoded as:

email=foo@bar.com&uid=10&role=user
Your "profile_for" function should not allow encoding metacharacters (& and =).
Eat them, quote them, whatever you want to do, but don't let people set their
email address to "foo@bar.com&role=admin".

Now, two more easy functions. Generate a random AES key, then:

Encrypt the encoded user profile under the key; "provide" that to the "attacker".
Decrypt the encoded user profile and parse it.
Using only the user input to profile_for() (as an oracle to generate "valid"
ciphertexts) and the ciphertexts themselves, make a role=admin profile.
"""

from utils.aes import decrypt_ECB, encrypt_ECB, generate_random_aes_key
from utils.padding import add_padding, remove_padding

uids: list[int] = []


def parse_kv(s: str) -> dict[str, str | int]:
    result: dict[str, str | int] = {}
    for part in s.split("&"):
        if "=" in part:
            key, value = part.split("=", 1)
            if value.isdigit():
                result[key] = int(value)
            else:
                result[key] = value
    return result


def gen_uid() -> int:
    global uids
    uid = len(uids)
    uids.append(uid)
    return uid


def profile_for(email: str) -> str:
    uid = gen_uid()
    email = email.split("&")[0]
    email = email.split("=")[0]
    s = f"email={email}&uid={uid}&role=user"
    return s


key = generate_random_aes_key()
profile_str = profile_for("foo@bar.com&age=69")
profile_pad = add_padding(profile_str.encode(), len(key))
profile_enc = encrypt_ECB(profile_pad, key)
print(profile_enc)
print(parse_kv(remove_padding(decrypt_ECB(profile_enc, key)).decode()))
