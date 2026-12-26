__all__ = ["md4", "nt_hash"]


def _left_rotate(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(data: bytes) -> bytes:
    """MD4 (RFC 1320). Возвращает 16 байт."""
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    ml = len(data) * 8
    data = data + b"\x80"
    data += b"\x00" * ((56 - len(data) % 64) % 64)
    data += ml.to_bytes(8, "little")

    for i in range(0, len(data), 64):
        X = [int.from_bytes(data[i + 4 * j:i + 4 * j + 4], "little")
             for j in range(16)]
        aa, bb, cc, dd = a, b, c, d

        # Раунд 1
        for j in range(16):
            k = j
            s = [3, 7, 11, 19][j % 4]
            if j % 4 == 0:
                a = _left_rotate(a + ((b & c) | (~b & d)) + X[k], s)
            elif j % 4 == 1:
                d = _left_rotate(d + ((a & b) | (~a & c)) + X[k], s)
            elif j % 4 == 2:
                c = _left_rotate(c + ((d & a) | (~d & b)) + X[k], s)
            else:
                b = _left_rotate(b + ((c & d) | (~c & a)) + X[k], s)

        # Раунд 2
        order2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
        for idx, k in enumerate(order2):
            s = [3, 5, 9, 13][idx % 4]
            if idx % 4 == 0:
                a = _left_rotate(a + ((b & c) | (b & d) | (c & d)) + X[k] + 0x5A827999, s)
            elif idx % 4 == 1:
                d = _left_rotate(d + ((a & b) | (a & c) | (b & c)) + X[k] + 0x5A827999, s)
            elif idx % 4 == 2:
                c = _left_rotate(c + ((d & a) | (d & b) | (a & b)) + X[k] + 0x5A827999, s)
            else:
                b = _left_rotate(b + ((c & d) | (c & a) | (d & a)) + X[k] + 0x5A827999, s)

        # Раунд 3
        order3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        for idx, k in enumerate(order3):
            s = [3, 9, 11, 15][idx % 4]
            if idx % 4 == 0:
                a = _left_rotate(a + (b ^ c ^ d) + X[k] + 0x6ED9EBA1, s)
            elif idx % 4 == 1:
                d = _left_rotate(d + (a ^ b ^ c) + X[k] + 0x6ED9EBA1, s)
            elif idx % 4 == 2:
                c = _left_rotate(c + (d ^ a ^ b) + X[k] + 0x6ED9EBA1, s)
            else:
                b = _left_rotate(b + (c ^ d ^ a) + X[k] + 0x6ED9EBA1, s)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return (a.to_bytes(4, "little") + b.to_bytes(4, "little")
            + c.to_bytes(4, "little") + d.to_bytes(4, "little"))


def nt_hash(password: str) -> bytes:
    """NT Hash = MD4(UTF-16LE(password)). Для etype 23 соль не используется."""
    return md4(password.encode("utf-16-le"))