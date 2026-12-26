import argparse
import hashlib
import hmac
import json
import random
import struct
from pathlib import Path

from md4 import nt_hash

REALM = "LAB.EXAMPLE"
DEFAULT = Path(__file__).with_name("asrep.txt")
USERS = Path(__file__).with_name("users.jsonl")

# Учебный словарь паролей: Hashcat должен их найти.
PASSWORD_WORDS = [
    "password", "qwerty", "123456", "letmein", "welcome",
    "student", "lab2024", "kerberos", "asrep", "changeme",
]

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def der_int(n: int) -> bytes:
    if n == 0:
        return der(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 8) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return der(0x02, b)


def der_octet(b: bytes) -> bytes:
    return der(0x04, b)


def der_general_string(s: str) -> bytes:
    return der(0x1B, s.encode("utf-8"))


def der_generalized_time(t: str) -> bytes:
    return der(0x18, t.encode("ascii"))


def der_sequence(*parts: bytes) -> bytes:
    return der(0x30, b"".join(parts))


def der_context(n: int, body: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | n
    return der(tag, body)


def der_bit_string(bits: int, nbytes: int = 4) -> bytes:
    """BIT STRING: первый байт — число неиспользуемых бит, затем данные."""
    data = bits.to_bytes(nbytes, "big")
    return der(0x03, b"\x00" + data)


def principal(name_type: int, name_string: list[str]) -> bytes:
    return der_sequence(
        der_context(0, der_int(name_type), constructed=False),
        der_context(1, der_sequence(*[der_general_string(s) for s in name_string])),
    )


# ---------- Kerberos etype 23 (RC4-HMAC): ключ = NT Hash ----------

def string_to_key_rc4(password: str) -> bytes:
    """Для etype 23 (RC4-HMAC) ключ — это NT Hash пароля."""
    return nt_hash(password)


def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def rc4_hmac_encrypt(key: bytes, plaintext: bytes, usage: int = 8) -> tuple[bytes, bytes]:
    """RFC 4757 §3: для AS-REP etype 23 usage = 8.
    K1 = HMAC-MD5(key, LE32(usage)), checksum = HMAC-MD5(K1, plaintext),
    K2 = HMAC-MD5(K1, checksum), ciphertext = RC4(K2, plaintext).
    """
    k1 = hmac.new(key, struct.pack("<I", usage), hashlib.md5).digest()
    checksum = hmac.new(k1, plaintext, hashlib.md5).digest()
    k2 = hmac.new(k1, checksum, hashlib.md5).digest()
    return rc4(k2, plaintext), checksum


# ---------- Сборка EncASRepPart и строки Hashcat ----------

def build_enc_as_rep_part(username: str, nonce: int, session_key: bytes) -> bytes:
    """EncKDCRepPart по RFC 4120 (поля в порядке спецификации).

    EncKDCRepPart ::= SEQUENCE {
        key            [0] EncryptionKey,
        last-req       [1] LastReq,
        nonce          [2] UInt32,
        key-expiration [3] KerberosTime OPTIONAL,
        flags          [4] TicketFlags,      -- BIT STRING
        authtime       [5] KerberosTime,
        starttime      [6] KerberosTime OPTIONAL,
        endtime        [7] KerberosTime,
        renew-till     [8] KerberosTime OPTIONAL,
        srealm         [9] Realm,
        sname          [10] PrincipalName,
        caddr          [11] HostAddresses OPTIONAL
    }
    """
    return der_sequence(
        der_context(0, der_sequence(  # key [0]
            der_context(0, der_int(23), constructed=False),          # keytype = 23
            der_context(1, der_octet(session_key), constructed=False),
        )),
        der_context(1, der_sequence(  # last-req [1]
            der_sequence(
                der_context(0, der_int(0), constructed=False),
                der_context(1, der_generalized_time("20240101000000Z"), constructed=False),
            ),
        )),
        der_context(2, der_int(nonce), constructed=False),             # nonce [2]
        # key-expiration [3] OPTIONAL — пропускаем
        der_context(4, der_bit_string(0x40810000), constructed=False), # flags [4]
        der_context(5, der_generalized_time("20240101000000Z"), constructed=False),  # authtime [5]
        # starttime [6] OPTIONAL — пропускаем
        der_context(7, der_generalized_time("20240102000000Z"), constructed=False),  # endtime [7]
        # renew-till [8] OPTIONAL — пропускаем
        der_context(9, der_general_string(REALM), constructed=False),  # srealm [9]
        der_context(10, principal(1, [username]), constructed=True),   # sname [10]
    )


def make_asrep(username: str, password: str, rng: random.Random) -> str:
    """Возвращает строку в каноническом формате hashcat -m 18200:
    $krb5asrep$23$user@realm:checksum$cipher
    """
    key = string_to_key_rc4(password)
    nonce = rng.randrange(1, 2**31 - 1)
    session_key = bytes(rng.randrange(256) for _ in range(16))
    enc_part = build_enc_as_rep_part(username, nonce, session_key)
    ciphertext, checksum = rc4_hmac_encrypt(key, enc_part, usage=8)
    return (f"$krb5asrep$23${username}@{REALM}:{checksum.hex()}"
            f"${ciphertext.hex()}")


# ---------- Самопроверка формата ----------

def self_check(path: Path) -> int:
    """Проверяет, что строки проходят лимиты hashcat -m 18200."""
    bad = 0
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        parts = line.split("$")
        # Ожидается: ['', 'krb5asrep', '23', 'user@realm:checksum', 'cipher']
        if len(parts) != 5:
            print(f"строка {n}: {len(parts) - 1} разделителей, ожидалось 4")
            bad += 1
            continue
        user_realm = parts[3]
        if ":" not in user_realm:
            print(f"строка {n}: нет ':' между realm и checksum")
            bad += 1
            continue
        checksum = user_realm.rsplit(":", 1)[1]
        cipher = parts[4]
        if len(checksum) != 32:
            print(f"строка {n}: checksum {len(checksum)} hex, ожидалось 32")
            bad += 1
        if len(cipher) > 512:
            print(f"строка {n}: cipher {len(cipher)} hex > 512")
            bad += 1
    return bad


def samples(count: int, seed: int = 20240101):
    rng = random.Random(seed)
    for i in range(1, count + 1):
        username = f"student{i}"
        password = PASSWORD_WORDS[(i - 1) % len(PASSWORD_WORDS)]
        hash_line = make_asrep(username, password, rng)
        yield {"user": username, "password": password,
               "hash": hash_line, "case": "asrep_etype23"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--output", type=Path, default=DEFAULT,
                        help="файл с хешами для Hashcat (-m 18200)")
    parser.add_argument("--users", type=Path, default=USERS,
                        help="JSONL с парами user/password для сверки")
    parser.add_argument("--seed", type=int, default=20240101)
    args = parser.parse_args()
    if args.count < 1:
        parser.error("--count должен быть положительным")

    with args.output.open("w", encoding="utf-8", newline="\n") as hashes, \
         args.users.open("w", encoding="utf-8", newline="\n") as users:
        for row in samples(args.count, args.seed):
            print(row["hash"], file=hashes)
            print(json.dumps({"user": row["user"], "password": row["password"]},
                             ensure_ascii=False), file=users)

    bad = self_check(args.output)
    print(f"Записано {args.count} хешей в {args.output} и паролей в {args.users}")
    print(f"Ошибок формата: {bad}")
    print("Проверка Hashcat: hashcat -m 18200 -a 0 " + str(args.output) +
          " <wordlist> --potfile-path pot.txt --outfile out.txt")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()