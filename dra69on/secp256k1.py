"""Pure-Python secp256k1, HASH160, Base58Check, and WIF primitives.

Zero external dependencies. Uses Jacobian projective coordinates for fast
scalar multiplication (k * G).
"""

from __future__ import annotations

import hashlib
from typing import List, Optional, Tuple

# secp256k1 curve parameters: y^2 = x^3 + 7 (mod P)
P: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
A: int = 0
B: int = 7
H: int = 1  # cofactor

Point = Optional[Tuple[int, int]]
JacobianPoint = Tuple[int, int, int]  # (X, Y, Z); Z == 0 represents infinity

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def ripemd160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", data).digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def base58_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def base58check_encode(payload: bytes) -> str:
    checksum = sha256d(payload)[:4]
    return base58_encode(payload + checksum)


def base58check_decode(addr: str) -> bytes:
    num = 0
    for ch in addr:
        idx = BASE58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big")
    pad = 0
    for ch in addr:
        if ch == "1":
            pad += 1
        else:
            break
    full = b"\x00" * pad + raw
    if len(full) < 5:
        raise ValueError("Base58Check payload too short")
    payload, checksum = full[:-4], full[-4:]
    if sha256d(payload)[:4] != checksum:
        raise ValueError("Base58Check checksum mismatch")
    return payload


def p2pkh_address_from_hash160(h160: bytes) -> str:
    if len(h160) != 20:
        raise ValueError("HASH160 must be 20 bytes")
    return base58check_encode(b"\x00" + h160)


def p2pkh_address_from_pubkey(pubkey: bytes) -> str:
    return p2pkh_address_from_hash160(hash160(pubkey))


def wif_encode(privkey: int, compressed: bool = True) -> str:
    if not (1 <= privkey < N):
        raise ValueError("Private key out of secp256k1 range")
    raw = b"\x80" + privkey.to_bytes(32, "big") + (b"\x01" if compressed else b"")
    return base58check_encode(raw)


def wif_decode(wif: str) -> Tuple[int, bool]:
    payload = base58check_decode(wif)
    if not payload or payload[0] != 0x80:
        raise ValueError("Not a mainnet WIF private key")
    if len(payload) == 34 and payload[-1] == 0x01:
        return int.from_bytes(payload[1:33], "big"), True
    if len(payload) == 33:
        return int.from_bytes(payload[1:33], "big"), False
    raise ValueError(f"Unexpected WIF payload length: {len(payload)}")


# --- Fast Jacobian elliptic-curve arithmetic on secp256k1 (a = 0) ---

def _jac_double(pt: JacobianPoint) -> JacobianPoint:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    # Standard a=0 doubling formulas (EFD dbl-2009-l)
    ysq = (y1 * y1) % P
    s = (4 * x1 * ysq) % P
    m = (3 * x1 * x1) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * ysq * ysq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(pt1: JacobianPoint, pt2: JacobianPoint) -> JacobianPoint:
    x1, y1, z1 = pt1
    x2, y2, z2 = pt2
    if z1 == 0:
        return pt2
    if z2 == 0:
        return pt1
    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jac_double(pt1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hh = (h * h) % P
    hhh = (h * hh) % P
    v = (u1 * hh) % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _jac_to_affine(pt: JacobianPoint) -> Point:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    j1 = (p1[0], p1[1], 1)
    j2 = (p2[0], p2[1], 1)
    return _jac_to_affine(_jac_add(j1, j2))


def _jac_add_affine(p1: JacobianPoint, ax: int, ay: int) -> JacobianPoint:
    """Fast mixed Jacobian + Affine point addition (Z2 = 1)."""
    x1, y1, z1 = p1
    if z1 == 0:
        return (ax, ay, 1)
    z1z1 = (z1 * z1) % P
    u2 = (ax * z1z1) % P
    s2 = (ay * z1 * z1z1) % P
    if x1 == u2:
        if y1 == s2:
            return _jac_double(p1)
        return (0, 1, 0)
    h = (u2 - x1) % P
    r = (s2 - y1) % P
    hh = (h * h) % P
    hhh = (h * hh) % P
    v = (x1 * hh) % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - y1 * hhh) % P
    z3 = (z1 * h) % P
    return (x3, y3, z3)


_G_TABLE: Optional[List[List[Optional[Tuple[int, int]]]]] = None


def _build_g_table() -> List[List[Optional[Tuple[int, int]]]]:
    """Precompute 32 x 255 affine table of (2^(8*i) * j) * G using batched Montgomery inversion."""
    jac_pts: List[JacobianPoint] = []
    # Start at G, double 8 times between windows
    cur_win: JacobianPoint = (GX, GY, 1)
    for _ in range(32):
        acc: JacobianPoint = cur_win
        for _j in range(1, 256):
            jac_pts.append(acc)
            acc = _jac_add(acc, cur_win)
        for _ in range(8):
            cur_win = _jac_double(cur_win)

    # Batched Montgomery inversion of all Z coordinates (single modular inverse!)
    zs = [pt[2] for pt in jac_pts]
    prefix: List[int] = []
    prod = 1
    for z in zs:
        prefix.append(prod)
        prod = (prod * z) % P
    inv_prod = pow(prod, P - 2, P)
    inv_zs = [0] * len(zs)
    for i in range(len(zs) - 1, -1, -1):
        inv_zs[i] = (inv_prod * prefix[i]) % P
        inv_prod = (inv_prod * zs[i]) % P

    table: List[List[Optional[Tuple[int, int]]]] = []
    idx = 0
    for _ in range(32):
        row: List[Optional[Tuple[int, int]]] = [None]  # j=0 unused (byte==0 skipped)
        for _j in range(1, 256):
            x, y, _z = jac_pts[idx]
            iz = inv_zs[idx]
            iz2 = (iz * iz) % P
            iz3 = (iz2 * iz) % P
            row.append(((x * iz2) % P, (y * iz3) % P))
            idx += 1
        table.append(row)
    return table


def scalar_mult(k: int, point: Point = (GX, GY)) -> Point:
    k %= N
    if k == 0 or point is None:
        return None
    if point == (GX, GY):
        global _G_TABLE
        if _G_TABLE is None:
            _G_TABLE = _build_g_table()
        raw = k.to_bytes(32, "big")
        result: JacobianPoint = (0, 1, 0)
        tbl = _G_TABLE
        add_aff = _jac_add_affine
        for i in range(32):
            b = raw[31 - i]
            if b:
                pt = tbl[i][b]
                assert pt is not None
                result = add_aff(result, pt[0], pt[1])
        return _jac_to_affine(result)

    result = (0, 1, 0)
    addend: JacobianPoint = (point[0], point[1], 1)
    while k:
        if k & 1:
            result = _jac_add(result, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_affine(result)


def pubkey_from_privkey(privkey: int, compressed: bool = True) -> bytes:
    if not (1 <= privkey < N):
        raise ValueError(f"Private key out of secp256k1 range: {privkey:#x}")
    pt = scalar_mult(privkey)
    assert pt is not None
    x, y = pt
    if compressed:
        prefix = b"\x02" if (y & 1) == 0 else b"\x03"
        return prefix + x.to_bytes(32, "big")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def decompress_pubkey(pubkey: bytes) -> Tuple[int, int]:
    if len(pubkey) == 65 and pubkey[0] == 0x04:
        x = int.from_bytes(pubkey[1:33], "big")
        y = int.from_bytes(pubkey[33:65], "big")
        return (x, y)
    if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
        x = int.from_bytes(pubkey[1:33], "big")
        y_sq = (pow(x, 3, P) + B) % P
        y = pow(y_sq, (P + 1) // 4, P)
        if (y * y) % P != y_sq:
            raise ValueError("Point is not on secp256k1")
        want_odd = pubkey[0] == 0x03
        if (y & 1) != int(want_odd):
            y = P - y
        return (x, y)
    raise ValueError("Unsupported SEC1 public key encoding")


def compress_pubkey(pubkey: bytes) -> bytes:
    if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
        return pubkey
    x, y = decompress_pubkey(pubkey)
    prefix = b"\x02" if (y & 1) == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")
