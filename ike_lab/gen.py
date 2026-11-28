import argparse
import hmac
from pathlib import Path

FIELDS = ("Ni", "Nr", "g_x", "g_y", "Ci", "Cr", "SAi", "IDr")
CONTROL = Path(__file__).with_name("control.txt")


def load_control(path):
    data = {}

    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            name, value = line.split(":", 1)
            data[name.strip()] = bytes.fromhex(value.strip())

    return {name: data[name] for name in FIELDS}


def hash_r(password, data, algorithm):
    skeyid = hmac.digest(password, data["Ni"] + data["Nr"], algorithm)

    message = (
        data["g_y"] + data["g_x"] + data["Cr"] +
        data["Ci"] + data["SAi"] + data["IDr"]
    )

    return hmac.digest(skeyid, message, algorithm)


def main():
    parser = argparse.ArgumentParser(description="IKEv1 Aggressive test generator")
    parser.add_argument("-m", required=True, choices=["md5", "sha1"])
    parser.add_argument("-p", required=True, help="Test password")
    parser.add_argument("-o", type=Path, help="Optional output file")
    args = parser.parse_args()

    try:
        data = load_control(CONTROL)
        digest = hash_r(args.p.encode("utf-8"), data, args.m)
        result = "*".join([data[name].hex() for name in FIELDS] + [digest.hex()])

        if args.o:
            args.o.write_text(result + "\n", encoding="ascii")
        else:
            print(result)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
