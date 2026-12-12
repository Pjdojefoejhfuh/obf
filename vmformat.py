"""Shared bytecode format, crypto and Path2D derivation model for the
Luraph 15.2 (clone) VM engine.

This module is the single source of truth used by:
  * luau_compiler.py  -- source (Luau AST) -> protos in this format
  * vmgen.py          -- protos -> generated Lua VM file
  * decompile_vm.py   -- generated file -> decrypted protos -> Lua source

Instruction word (serialized, little-endian):  u8 opcode, u16 A, i32 B, i32 C
Opcodes are permuted per build (logical -> byte) by the generator; the
permutation table is stored (obfuscated arithmetically) in the output file.
"""
import hashlib
import json
import math
import random
import struct
from pathlib import Path

MASK32 = 0xFFFFFFFF

# Logical opcodes.  B/C operand meaning is defined by luau_compiler/vmgen.
OPS = [
    "LOADK",      # A=dest, B=const idx
    "LOADBOOL",   # A=dest, B=value(0/1), C=skip
    "LOADNIL",    # A=dest, B=count
    "MOVE",       # A=dest, B=src reg
    "GETUPVAL",   # A=dest, B=upval idx
    "SETUPVAL",   # A=upval idx, B=src reg
    "GETBOX",     # A=dest, B=boxed reg
    "SETBOX",     # A=boxed reg, B=src reg
    "MAKECELL",   # A=dest reg, B=src reg
    "GETGLOBAL",  # A=dest, B=const idx (name)
    "SETGLOBAL",  # A=src reg, B=const idx (name)
    "GETTABLE",   # A=dest, B=table reg, C=key RK
    "SETTABLE",   # A=table reg, B=key RK, C=src reg
    "NEWTABLE",   # A=dest
    "SELF",       # A=base reg, B=key RK(const)
    "ADD", "SUB", "MUL", "DIV", "FLOORDIV", "MOD", "POW",  # A=dest,B/C RK
    "UNM", "NOT", "LEN",  # A=dest, B=src
    "CONCAT",     # A=dest, B/C RK
    "JMP",        # B=relative offset
    "TEST",       # A=reg, C=mode -- skip next instr if truthiness != C
    "CALL",       # A=base, B=nargs+1 (0=top), C=nresults+1 (0=top)
    "RETURN",     # A=base, B=nvalues+1 (0=top)
    "TAILCALL",   # like CALL
    "CLOSURE",    # A=dest, B=proto id
    "VARARG",     # A=dest, B=n+1 (0=all)
    "SETLISTM",   # A=table reg, B=count (0=top), C=start index (1-based)
    "PACK",       # A=dest, B=src base, C=count (0=top)
    "ITERSEL",    # A=dest state reg, B=pack reg
    "TFORCALL",   # A=vars base, B=state reg, C=nvars
    "FORCHK",     # A=idx, B=limit, C=step -- skip next (JMP end) on exit
    "IFNIL",      # A=reg, B=relative offset when nil
    "TOSTR",      # A=reg (in place)
    "EQB", "NEB", "LTB", "LEB", "GTB", "GEB",  # A=dest bool, B/C RK
]
OP_INDEX = {name: i for i, name in enumerate(OPS)}

# RK convention: operand >= 0 -> register; operand < 0 -> constant (-op-1).


# --------------------------------------------------------------------------
# 32-bit helpers (identical arithmetic is generated in Lua by vmgen)
# --------------------------------------------------------------------------

def mul32(a, b):
    return (a & MASK32) * (b & MASK32) & MASK32


def bxor32(a, b):
    return (a ^ b) & MASK32


def mix32(x):
    x &= MASK32
    x ^= x >> 16
    x = mul32(x, 0x45D9F3B)
    x ^= x >> 16
    x = mul32(x, 0x45D9F3B)
    x ^= x >> 16
    return x & MASK32


def keystream(data, seed, variant):
    """XOR `data` with the variant keystream seeded by `seed`."""
    out = bytearray()
    if variant == 0:  # LCG mod 2147483647
        state = seed % 2147483647 or 1
        for byte in data:
            state = (state * 48271 + 289613977) % 2147483647
            out.append(byte ^ (state & 0xFF))
    elif variant == 1:  # xorshift32
        state = seed & MASK32 or 1
        for byte in data:
            state ^= (state << 13) & MASK32
            state ^= state >> 17
            state ^= (state << 5) & MASK32
            state &= MASK32
            out.append(byte ^ ((state >> 24) & 0xFF))
    else:  # Numerical Recipes LCG32
        state = seed & MASK32 or 1
        for byte in data:
            state = (state * 1664525 + 1013904223) & MASK32
            out.append(byte ^ ((state >> 16) & 0xFF))
    return bytes(out)


# --------------------------------------------------------------------------
# Proto serialization
# --------------------------------------------------------------------------
# Plaintext layout (per proto), then encrypted as one outer blob:
#   u8 ver, u16 np, u8 va, u16 nboxed, boxed regs (u16 each)
#   u16 nupv, descriptors (u8 kind, u16 idx) each
#   u32 ncode, code (u8 op, u16 A, i32 B, i32 C each)
#   u32 nconst, offsets (u32 each), lengths (u32 each)
#   u32 kblob_len, u32 nchild, child ids (u32 each)
#   outline (recursive, see encode_outline)
#   kblob[ciphertext] appended after the plaintext layout above by caller:
#   outer = encrypt(keystream, L1 || kblob)
# Constants inside kblob are additionally XORed per-constant (lazy decode).

class Reader:
    def __init__(self, data):
        self.d = data
        self.p = 0

    def u8(self):
        v = self.d[self.p]; self.p += 1; return v

    def u16(self):
        v = struct.unpack_from("<H", self.d, self.p)[0]; self.p += 2; return v

    def u32(self):
        v = struct.unpack_from("<I", self.d, self.p)[0]; self.p += 4; return v

    def i32(self):
        v = struct.unpack_from("<i", self.d, self.p)[0]; self.p += 4; return v

    def take(self, n):
        v = self.d[self.p:self.p + n]; self.p += n; return v


def encode_outline(items):
    out = bytearray()
    out += struct.pack("<I", len(items))
    for it in items:
        out += encode_outline_item(it)
    return bytes(out)


ITEM_KIND = {"stmt": 0, "if": 1, "while": 2, "repeat": 3, "fornum": 4, "forin": 5}


def encode_outline_item(it):
    k = it["k"]
    out = bytearray([ITEM_KIND[k]])
    if k == "stmt":
        out += struct.pack("<II", it["s"], it["e"])
    elif k == "if":
        out += struct.pack("<IIII", it["cond_s"], it["testpc"], it["else_start"], it["end"])
        out += encode_outline(it["then"])
        out += encode_outline(it["else"])
    elif k == "while":
        out += struct.pack("<IIIII", it["cond_s"], it["testpc"], it["loop_end"],
                           it["continue_pc"], it["break_pc"])
        out += encode_outline(it["body"])
    elif k == "repeat":
        out += struct.pack("<IIII", it["cond_s"], it["testpc"], it["loop_end"], it["continue_pc"])
        out += encode_outline(it["body"])
    elif k == "fornum":
        out += struct.pack("<IIIIIIII", it["init_s"], it["init_e"], it["chkpc"], it["body_start"],
                           it["inc_s"], it["inc_e"], it["loop_end"], it["idx"])
        out += struct.pack("<III", it["limit"], it["step"], it["break_pc"])
        out += encode_outline(it["body"])
    elif k == "forin":
        out += struct.pack("<IIIIII", it["init_s"], it["init_e"], it["top_pc"],
                           it["vars_base"], it["loop_end"], it["break_pc"])
        out += encode_outline(it["body"])
    return bytes(out)


def decode_outline(r):
    n = r.u32()
    return [decode_outline_item(r) for _ in range(n)]


def decode_outline_item(r):
    kind = r.u8()
    if kind == 0:
        return {"k": "stmt", "s": r.u32(), "e": r.u32()}
    if kind == 1:
        cond_s, testpc, else_start, end = struct.unpack_from("<IIII", r.d, r.p); r.p += 16
        return {"k": "if", "cond_s": cond_s, "testpc": testpc, "else_start": else_start,
                "end": end, "then": decode_outline(r), "else": decode_outline(r)}
    if kind == 2:
        cond_s, testpc, loop_end, cont, brk = struct.unpack_from("<IIIII", r.d, r.p); r.p += 20
        return {"k": "while", "cond_s": cond_s, "testpc": testpc, "loop_end": loop_end,
                "continue_pc": cont, "break_pc": brk, "body": decode_outline(r)}
    if kind == 3:
        cond_s, testpc, loop_end, cont = struct.unpack_from("<IIII", r.d, r.p); r.p += 16
        return {"k": "repeat", "cond_s": cond_s, "testpc": testpc, "loop_end": loop_end,
                "continue_pc": cont, "body": decode_outline(r)}
    if kind == 4:
        vals = struct.unpack_from("<IIIIIIII", r.d, r.p); r.p += 32
        lim, step, brk = struct.unpack_from("<III", r.d, r.p); r.p += 12
        return {"k": "fornum", "init_s": vals[0], "init_e": vals[1], "chkpc": vals[2],
                "body_start": vals[3], "inc_s": vals[4], "inc_e": vals[5],
                "loop_end": vals[6], "idx": vals[7], "limit": lim, "step": step,
                "break_pc": brk, "body": decode_outline(r)}
    if kind == 5:
        vals = struct.unpack_from("<IIIIII", r.d, r.p); r.p += 24
        return {"k": "forin", "init_s": vals[0], "init_e": vals[1], "top_pc": vals[2],
                "vars_base": vals[3], "loop_end": vals[4], "break_pc": vals[5],
                "body": decode_outline(r)}
    raise ValueError(f"bad outline kind {kind}")


def const_entry_bytes(value):
    if value is None:
        return bytes([0])
    if value is True or value is False:
        return bytes([1, 1 if value else 0])
    if isinstance(value, str):
        raw = value.encode("utf-8", "surrogateescape")
        return bytes([3]) + struct.pack("<I", len(raw)) + raw
    # number
    return bytes([2]) + struct.pack("<d", float(value))


def parse_const_entry(data):
    tag = data[0]
    if tag == 0:
        return None
    if tag == 1:
        return data[1] != 0
    if tag == 2:
        return struct.unpack("<d", data[1:9])[0]
    if tag == 3:
        n = struct.unpack_from("<I", data, 1)[0]
        return data[5:5 + n].decode("utf-8", "surrogateescape")
    raise ValueError("bad const tag")


def serialize_proto(proto, perm, proto_key, variant):
    """proto: dict with np, va, boxed, upv, code[(op,A,B,C)], consts, children,
    outline.  perm: logical op index -> byte.  Returns outer-encrypted blob."""
    l1 = bytearray()
    l1.append(1)
    l1 += struct.pack("<H", proto["np"])
    l1.append(1 if proto["va"] else 0)
    l1 += struct.pack("<H", len(proto["boxed"]))
    for r in proto["boxed"]:
        l1 += struct.pack("<H", r)
    l1 += struct.pack("<H", len(proto["upv"]))
    for kind, idx in proto["upv"]:
        kind_int = 0 if kind in (0, "local") else 1
        l1.append(kind_int); l1 += struct.pack("<H", idx)
    l1 += struct.pack("<I", len(proto["code"]))
    for op, a, b, c in proto["code"]:
        l1.append(perm[OP_INDEX[op]] if isinstance(op, str) else perm[op])
        l1 += struct.pack("<Hi i".replace(" ", ""), a, b, c)
    # constants: encrypt each entry with its own key; record offsets/lengths
    kblob = bytearray()
    offsets, lengths = [], []
    for i, value in enumerate(proto["consts"]):
        plain = const_entry_bytes(value)
        ck = mix32(proto_key ^ mul32(i + 1, 0x9E3779B1))
        enc = keystream(plain, ck, variant)
        offsets.append(len(kblob)); lengths.append(len(enc))
        kblob += enc
    l1 += struct.pack("<I", len(proto["consts"]))
    for o in offsets:
        l1 += struct.pack("<I", o)
    for ln in lengths:
        l1 += struct.pack("<I", ln)
    l1 += struct.pack("<I", len(kblob))
    l1 += struct.pack("<I", len(proto["children"]))
    for ch in proto["children"]:
        l1 += struct.pack("<I", ch)
    l1 += encode_outline(proto["outline"])
    outer_plain = bytes(l1) + bytes(kblob)
    return keystream(outer_plain, proto_key, variant)


def deserialize_proto(blob_plain):
    """blob_plain: outer-decrypted bytes.  Returns proto dict with logical
    opcode bytes still permuted (caller maps them) and raw kblob."""
    r = Reader(blob_plain)
    assert r.u8() == 1
    proto = {}
    proto["np"] = r.u16()
    proto["va"] = r.u8()
    nb = r.u16()
    proto["boxed"] = [r.u16() for _ in range(nb)]
    nu = r.u16()
    proto["upv"] = []
    for _ in range(nu):
        kind = r.u8(); idx = r.u16()
        proto["upv"].append((kind, idx))
    nc = r.u32()
    proto["code"] = []
    for _ in range(nc):
        ob = r.u8(); a = r.u16(); b = r.i32(); c = r.i32()
        proto["code"].append((ob, a, b, c))
    nk = r.u32()
    offsets = [r.u32() for _ in range(nk)]
    lengths = [r.u32() for _ in range(nk)]
    klen = r.u32()
    nch = r.u32()
    proto["children"] = [r.u32() for _ in range(nch)]
    proto["outline"] = decode_outline(r)
    proto["kblob"] = r.take(klen)
    proto["koff"] = offsets
    proto["klen"] = lengths
    return proto


def decrypt_const(proto, idx, proto_key, variant):
    off = proto["koff"][idx]
    ln = proto["klen"][idx]
    enc = proto["kblob"][off:off + ln]
    ck = mix32(proto_key ^ mul32(idx + 1, 0x9E3779B1))
    return parse_const_entry(keystream(enc, ck, variant))


# --------------------------------------------------------------------------
# Path2D model (mirrors core/pes_luasym.py semantics; cubic/quadratic/linear
# segments built from control points, UDim2 resolved against frame size).
# Derivation uses only analytic queries (GetPositionOnCurve /
# GetTangentOnCurve); arc-length queries are probe-only.
# --------------------------------------------------------------------------

def _f32(x):
    return struct.unpack("<f", struct.pack("<f", float(x)))[0]


def qround(value, scale):
    """Round half up at `scale`, identical in Python/Lua (float64)."""
    return int(math.floor(value * scale + 0.5))


def _resolve(u, w, h, f32):
    f = _f32 if f32 else float
    return f(f(u[0] * w) + u[1]), f(f(u[2] * h) + u[3])


def build_segments(control_points, w, h, f32=True):
    """control_points: list of [pos, left, right] UDim2 quadruples.
    Returns list of coefficient dicts."""
    f = _f32 if f32 else float
    pts = []
    for pos, left, right in control_points:
        px, py = _resolve(pos, w, h, f32)
        lx, ly = _resolve(left, w, h, f32)
        rx, ry = _resolve(right, w, h, f32)
        pts.append((px, py, lx, ly, rx, ry))
    segs = []
    for i in range(len(pts) - 1):
        a, b = pts[i], pts[i + 1]
        s = [a[0], a[1]]
        if a[4] != 0 or a[5] != 0:
            s.extend([f(a[0] + a[4]), f(a[1] + a[5])])
        if b[2] != 0 or b[3] != 0:
            s.extend([f(b[0] + b[2]), f(b[1] + b[3])])
        s.extend([b[0], b[1]])
        segs.append(_coeffs(s, f))
    return segs


def _coeffs(s, f):
    n = len(s) // 2
    x0, y0 = s[0], s[1]
    c = {"n": n, "x0": x0, "y0": y0}
    if n == 2:
        c["c1x"], c["c1y"] = f(s[2] - x0), f(s[3] - y0)
    elif n == 3:
        x1, y1, x2, y2 = s[2], s[3], s[4], s[5]
        c["c1x"], c["c1y"] = f(f(x1 - x0) * 2), f(f(y1 - y0) * 2)
        c["c2x"] = f(f(x0 - f(x1 * 2)) + x2)
        c["c2y"] = f(f(y0 - f(y1 * 2)) + y2)
    else:
        x1, y1, x2, y2, x3, y3 = s[2], s[3], s[4], s[5], s[6], s[7]
        c["c1x"], c["c1y"] = f(f(x1 - x0) * 3), f(f(y1 - y0) * 3)
        c["c2x"] = f(f(f(x0 - f(x1 * 2)) + x2) * 3)
        c["c2y"] = f(f(f(y0 - f(y1 * 2)) + y2) * 3)
        c["c3x"] = f(f(f(x3 - x0) + f(x1 * 3)) - f(x2 * 3))
        c["c3y"] = f(f(f(y3 - y0) + f(y1 * 3)) - f(y2 * 3))
    return c


def _eval(c, u, f):
    if c["n"] == 2:
        return f(c["x0"] + f(c["c1x"] * u)), f(c["y0"] + f(c["c1y"] * u))
    if c["n"] == 3:
        return (f(c["x0"] + f(f(c["c1x"] + f(c["c2x"] * u)) * u)),
                f(c["y0"] + f(f(c["c1y"] + f(c["c2y"] * u)) * u)))
    ix = f(c["c2x"] + f(c["c3x"] * u)); iy = f(c["c2y"] + f(c["c3y"] * u))
    return (f(c["x0"] + f(f(c["c1x"] + f(ix * u)) * u)),
            f(c["y0"] + f(f(c["c1y"] + f(iy * u)) * u)))


def _tangent(c, u, f):
    if c["n"] == 2:
        return c["c1x"], c["c1y"]
    if c["n"] == 3:
        k = f(u * 2)
        return f(c["c1x"] + f(c["c2x"] * k)), f(c["c1y"] + f(c["c2y"] * k))
    k = f(3 * u)
    return (f(c["c1x"] + f(u * f(f(c["c2x"] * 2) + f(c["c3x"] * k)))),
            f(c["c1y"] + f(u * f(f(c["c2y"] * 2) + f(c["c3y"] * k)))))


def analytic_answers(profile, f32=True):
    """Ordered quantized-input answers for analytic queries.
    Returns list of (method, [x, y]) float pairs (unquantized)."""
    f = _f32 if f32 else float
    w, h = profile["size"][1], profile["size"][3]
    segs = build_segments(profile["controlPoints"], w, h, f32)
    out = []
    for q in profile["queries"]:
        method = q["method"]
        if method not in ("GetPositionOnCurve", "GetTangentOnCurve"):
            continue
        t = f(q["t"])
        n = len(segs)
        x = f(t * n)
        k = min(int(math.floor(x)), n - 1)
        u = f(x - k)
        c = segs[k]
        if method == "GetPositionOnCurve":
            px, py = _eval(c, u, f)
            out.append((method, [f(px / w), f(py / h)]))
        else:
            out.append((method, list(_tangent(c, u, f))))
    return out


def hash_answers(answers, qpos, qtan):
    """Mix quantized answers into the derivation hash (must match Lua)."""
    h = 0x243F6A88
    for method, comps in answers:
        scale = qpos if method == "GetPositionOnCurve" else qtan
        for v in comps:
            q = qround(v, scale) & MASK32
            h = mix32(bxor32(h, mul32(q, 2654435761)))
            h = mix32((h + 0x9E3779B9) & MASK32)
    return h


def _margin(v, scale):
    frac = v * scale + 0.5
    return abs(frac - math.floor(frac) - 0.5)


def choose_quantization(profile):
    """Pick (qpos, qtan) so float32-model and float64-model quantized
    answers agree with a comfortable margin from rounding boundaries."""
    a32 = analytic_answers(profile, f32=True)
    a64 = analytic_answers(profile, f32=False)
    for qpos in (256, 128, 64, 32, 16, 8):
        for qtan in (16, 8, 4, 2, 1):
            ok = True
            for (m1, c1), (m2, c2) in zip(a32, a64):
                scale = qpos if m1 == "GetPositionOnCurve" else qtan
                for v1, v2 in zip(c1, c2):
                    if qround(v1, scale) != qround(v2, scale) or _margin(v1, scale) < 0.18:
                        ok = False
                        break
                if not ok:
                    break
            if ok:
                return qpos, qtan, a32
    return 8, 1, a64


def make_fresh_profile(rng):
    """Random per-script Path2D profile (derivation is analytic-only)."""
    for _attempt in range(60):
        w = rng.randint(120, 320)
        h = rng.randint(120, 320)
        npts = rng.randint(2, 4)

        def udim(scale_lo, scale_hi):
            def ms():
                return rng.randint(int(scale_lo * 16), int(scale_hi * 16)) / 16
            return [ms(), rng.randint(-10, 10), ms(), rng.randint(-10, 10)]

        def tangent():
            if rng.random() < 0.3:
                return [0, 0, 0, 0]
            return udim(-0.5, 0.5)

        cps = [[udim(-0.25, 0.75), tangent(), tangent()] for _ in range(npts)]
        queries = []
        for _ in range(rng.randint(6, 9)):
            method = rng.choice(["GetPositionOnCurve", "GetTangentOnCurve"])
            # keep t away from segment boundaries (float locate safety)
            t = round(rng.uniform(0.06, 0.94), 6)
            frac = (t * (npts - 1)) % 1.0
            if min(frac, 1 - frac) < 0.05:
                continue
            queries.append({"method": method, "t": t})
        queries.append({"method": "GetLength"})
        for _ in range(rng.randint(2, 4)):
            method = rng.choice(["GetPositionOnCurveArcLength", "GetTangentOnCurveArcLength"])
            queries.append({"method": method, "t": round(rng.uniform(0.05, 0.95), 6)})
        profile = {
            "sample": rng.choice([4, 7, 8, 9, 10]),
            "position": [0, rng.randint(-10, 10), 0, rng.randint(-10, 10)],
            "size": [0, w, 0, h],
            "controlPoints": cps,
            "queries": queries,
            "taskDelay": rng.randint(100, 900),
            "folderName": str(rng.randint(10 ** 9, 2 * 10 ** 9)),
        }
        qpos, qtan, answers = choose_quantization(profile)
        if not answers:
            continue
        profile["qpos"] = qpos
        profile["qtan"] = qtan
        profile["digest"] = hashlib.sha256(
            json.dumps(profile, sort_keys=True).encode()).hexdigest()
        return profile
    raise RuntimeError("could not generate a Path2D profile with safe margins")


def load_stored_profiles():
    path = Path(__file__).with_name("antitamper_profiles.json")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get("profiles") or {}
    except Exception:
        return {}
