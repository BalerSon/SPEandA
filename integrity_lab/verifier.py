import argparse
import hashlib
import hmac
import json
import os
import platform
import re
import struct
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from md4 import nt_hash


def read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Возвращает (tag, body, next_pos)."""
    if pos >= len(data):
        raise ValueError("обрыв ASN.1")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("обрыв длины")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or pos + n > len(data):
            raise ValueError("некорректная длина")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + length
    if end > len(data):
        raise ValueError("выход за границу")
    return tag, data[pos:end], end


def der_int(body: bytes) -> int:
    return int.from_bytes(body, "big", signed=True)


def parse_enc_as_rep_part(blob: bytes) -> dict:
    """Разбирает EncKDCRepPart (RFC 4120) и возвращает ключевые поля.
      key           [0]  → 0xA0 (constructed)
      last-req      [1]  → 0xA1
      nonce         [2]  → 0x82
      flags         [4]  → 0x84
      authtime      [5]  → 0x85
      endtime       [7]  → 0x87
      srealm        [9]  → 0x89
      sname         [10] → 0xAA (constructed)
    """
    tag, seq, end = read_tlv(blob, 0)
    if tag != 0x30 or end != len(blob):
        raise ValueError("EncKDCRepPart: ожидалась SEQUENCE")
    fields = {}
    pos = 0
    while pos < len(seq):
        t, body, pos = read_tlv(seq, pos)
        if t == 0xA0:  # key [0] EXPLICIT EncryptionKey
            kseq_tag, kseq, _ = read_tlv(body, 0)
            if kseq_tag != 0x30:
                raise ValueError("key: ожидалась SEQUENCE")
            kt = 0
            kpos = 0
            while kpos < len(kseq):
                kt_tag, kt_body, kpos = read_tlv(kseq, kpos)
                if kt_tag == 0x80:  # [0] keytype
                    _, int_body, _ = read_tlv(kt_body, 0)
                    kt = der_int(int_body)
                elif kt_tag == 0x81:  # [1] keyvalue
                    oct_tag, oct_body, _ = read_tlv(kt_body, 0)
                    if oct_tag == 0x04:
                        fields["session_key"] = oct_body
            fields["keytype"] = kt
        elif t == 0x82:  # nonce [2]
            _, int_body, _ = read_tlv(body, 0)
            fields["nonce"] = der_int(int_body)
        elif t == 0x89:  # srealm [9] GeneralString
            gs_tag, gs_body, _ = read_tlv(body, 0)
            if gs_tag == 0x1B:
                fields["realm"] = gs_body.decode("utf-8")
        elif t == 0xAA:  # sname [10] EXPLICIT PrincipalName
            pseq_tag, pseq, _ = read_tlv(body, 0)
            if pseq_tag != 0x30:
                raise ValueError("sname: ожидалась SEQUENCE")
            names = []
            ppos = 0
            while ppos < len(pseq):
                pt, pb, ppos = read_tlv(pseq, ppos)
                if pt == 0xA1:  # [1] name-string: SEQUENCE OF GeneralString
                    nseq_tag, nseq, _ = read_tlv(pb, 0)
                    if nseq_tag == 0x30:
                        npos = 0
                        while npos < len(nseq):
                            gt, gb, npos = read_tlv(nseq, npos)
                            if gt == 0x1B:
                                names.append(gb.decode("utf-8"))
            fields["sname"] = names
    return fields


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


def decrypt_rc4_hmac(key: bytes, ciphertext: bytes, checksum: bytes,
                     usage: int = 8) -> bytes | None:
    """RFC 4757 §3: для AS-REP etype 23 usage = 8.
    Возвращает plaintext или None при несовпадении checksum.
    """
    k1 = hmac.new(key, struct.pack("<I", usage), hashlib.md5).digest()
    k2 = hmac.new(k1, checksum, hashlib.md5).digest()
    plaintext = rc4(k2, ciphertext)
    if not hmac.compare_digest(hmac.new(k1, plaintext, hashlib.md5).digest(), checksum):
        return None
    return plaintext


# ---------- Разбор строки хеша и проверка ----------

# Канонический формат hashcat: $krb5asrep$23$user@realm:checksum$cipher
CANON_RE = re.compile(
    r"^\$krb5asrep\$23\$(?P<user>[^@$]+)@(?P<realm>[^:$]+)"
    r":(?P<checksum>[0-9a-fA-F]{32})\$(?P<cipher>[0-9a-fA-F]+)$"
)
# Старый формат: $krb5asrep$23$user@realm$cipher$checksum
OLD_RE = re.compile(
    r"^\$krb5asrep\$23\$(?P<user>[^@$]+)@(?P<realm>[^$]+)"
    r"\$(?P<cipher>[0-9a-fA-F]+)\$(?P<checksum>[0-9a-fA-F]{32})$"
)


def parse_hash(line: str) -> dict:
    line = line.strip()
    m = CANON_RE.match(line)
    if m:
        cipher = bytes.fromhex(m.group("cipher"))
        checksum = bytes.fromhex(m.group("checksum"))
    else:
        m = OLD_RE.match(line)
        if not m:
            raise ValueError("не формат $krb5asrep$23$user@realm:checksum$cipher")
        cipher = bytes.fromhex(m.group("cipher"))
        checksum = bytes.fromhex(m.group("checksum"))
    if len(checksum) != 16 or len(cipher) < 16:
        raise ValueError("некорректные длины cipher/checksum")
    return {"user": m.group("user"), "realm": m.group("realm"),
            "cipher": cipher, "checksum": checksum}


def verify_one(entry: dict, password: str) -> bool:
    """Пароль -> NT Hash -> расшифровка -> разбор ASN.1 -> сверка полей."""
    key = string_to_key_rc4(password)
    plaintext = decrypt_rc4_hmac(key, entry["cipher"], entry["checksum"])
    if plaintext is None:
        return False
    try:
        fields = parse_enc_as_rep_part(plaintext)
    except ValueError:
        return False
    return (fields.get("keytype") == 23
            and fields.get("realm") == entry["realm"]
            and "session_key" in fields and "nonce" in fields)


# ---------- Загрузка и прогон ----------

def load_hashes(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rows.append(parse_hash(line))
            except ValueError as exc:
                raise ValueError(f"Строка {number}: {exc}") from exc
    if not rows:
        raise ValueError("файл хешей пуст")
    return rows


def load_passwords(path: Path) -> list[str]:
    words = []
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            w = line.rstrip("\n")
            if w:
                words.append(w)
    if not words:
        raise ValueError("словарь паролей пуст")
    return words


def crack_all(hashes: list[dict], passwords: list[str]) -> list[str | None]:
    """Для каждого хеша возвращает найденный пароль или None."""
    found: list[str | None] = []
    for entry in hashes:
        hit = None
        for pw in passwords:
            if verify_one(entry, pw):
                hit = pw
                break
        found.append(hit)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path,
                        default=Path(__file__).with_name("asrep.txt"))
    parser.add_argument("--wordlist", type=Path,
                        default=Path(__file__).with_name("wordlist.txt"))
    parser.add_argument("--expected", type=Path,
                        default=Path(__file__).with_name("users.jsonl"),
                        help="эталон user/password для сверки (необязательно)")
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat должен быть положительным")

    try:
        hashes = load_hashes(args.input)
        passwords = load_passwords(args.wordlist)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    # Прогрев
    crack_all(hashes[:1], passwords)

    times = []
    for _ in range(args.repeat):
        start = perf_counter_ns()
        results = crack_all(hashes, passwords)
        times.append((perf_counter_ns() - start) / 1e6)

    found = sum(1 for r in results if r is not None)
    print(f"{platform.system()} {platform.release()}, Python {platform.python_version()}")
    cpu = os.getenv("PROCESSOR_IDENTIFIER") or platform.processor() or platform.machine()
    if Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.partition(":")[2].strip()
                break
    print(f"CPU: {cpu}, логических процессоров ОС: {os.cpu_count()}")
    print(f"Хешей: {len(hashes)}, паролей в словаре: {len(passwords)}")
    print(f"Найдено: {found}, не найдено: {len(hashes) - found}")

    errors = []
    if args.expected.exists():
        expected = {}
        with args.expected.open(encoding="utf-8-sig") as stream:
            for line in stream:
                row = json.loads(line)
                expected[row["user"]] = row["password"]
        for entry, got in zip(hashes, results):
            want = expected.get(entry["user"])
            if want != got:
                errors.append(entry["user"])
        print(f"Расхождений с эталоном: {len(errors)}")
        if errors:
            print("Первые расхождения:", errors[:10])

    print("Время проходов, мс:", ", ".join(f"{t:.3f}" for t in times))
    print(f"Медиана: {median(times):.3f} мс на набор")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())