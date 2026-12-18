import argparse
import hmac
import itertools
import math
import string
import time
from pathlib import Path

from generate import FIELDS, hash_r

ALPHABETS = {
    "a": string.ascii_letters + string.digits,
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
}


def load_test(path):
    parts = path.read_text(encoding="utf-8-sig").strip().split("*")

    if len(parts) != len(FIELDS) + 1:
        raise ValueError("Expected 9 hex fields")

    values = [bytes.fromhex(part) for part in parts]
    if not all(values):
        raise ValueError("Empty field")

    data = dict(zip(FIELDS, values[:-1]))
    target = values[-1]
    algorithm = {16: "md5", 20: "sha1"}.get(len(target))

    if algorithm is None:
        raise ValueError("HASH must be 16 or 20 bytes")

    return data, target, algorithm


def main():
    parser = argparse.ArgumentParser(description="Offline IKE lab password recovery")
    parser.add_argument("-m", required=True, help="Mask: a, d, l, u")
    parser.add_argument("file", type=Path)
    args = parser.parse_args()

    if not args.m or any(c not in ALPHABETS for c in args.m):
        parser.error("Mask must contain only a, d, l, u")

    try:
        data, target, algorithm = load_test(args.file)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    alphabets = [ALPHABETS[c] for c in args.m]
    total = math.prod(map(len, alphabets))
    print(f'Algorithm: {algorithm}; mask: {args.m}; candidates: {total}', flush=True)

    start = last = time.monotonic()

    for checked, chars in enumerate(itertools.product(*alphabets), 1):
        password = "".join(chars)
        digest = hash_r(password.encode("ascii"), data, algorithm)

        if hmac.compare_digest(digest, target):
            print(f'Password found: {password}')
            print(f'Checked: {checked}/{total}; time: {time.monotonic() - start:.3f} s')
            return 0

        if checked % 10000 == 0:
            now = time.monotonic()
            if now - last >= 1:
                print(f'Progress: {checked}/{total} ({checked / total:.2%}); '
                      f'{checked / (now - start):.0f} passwords/s', flush=True)
                last = now
    print(f'Password not found. Checked: {total}/{total}; '
          f'time: {time.monotonic() - start:.3f} s')
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
