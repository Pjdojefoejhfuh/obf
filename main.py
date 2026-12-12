#!/usr/bin/env python3
"""LpRh Obfuscator - Lua/Luau obfuscator with Luraph 15.2-shaped output.

Usage:
    start.bat                                  (Windows, asks for a file)
    python main.py a.lua -o e.lua [--seed N] [--engine vm|legacy|auto]
                   [--new | --old]
                   [--antitamper-profile N | --no-antitamper]
                   [--clone-tag] [--target-size N | --no-pad] [--no-subchunk]
                   [--crypto-variant 0|1|2]

Modes:
  --new: our VM engine (strict, no legacy fallback) + our fresh
    anti-tamper (new per-seed Path2D profile + probe suite; a stored
    profile is only used when --antitamper-profile N is given explicitly).
  --old: original source-encoding engine (vm.lua template) + stored
    original Luraph 15.2 anti-tamper profiles (1, 2, 3, 5, 6).
    (Reference originals: vm_original.lua.txt / anti_tamper_original.lua.txt
    in this folder -- the full real VM template whose payload format is
    the real proto stream, kept for reference; the legacy engine above is
    the working original-shape pipeline.)
  (neither): current auto behavior (VM first, legacy fallback).

Engines:
  vm (default when the Luau AST parser in ../bin is available):
    The source is parsed (Luau AST via pes-parser.exe) and compiled to a
    custom register bytecode.  The output is a real VM file in the shape of
    a Luraph v15.2 sample: inline setmetatable({...}) table, permuted
    numeric builtin slots, permuted opcode dispatch with one handler per
    opcode called from a flattened binary dispatch chain, per-proto
    encrypted bytecode with lazily decoded per-constant ciphertext, a
    loadstring'd sub-chunk of helper handlers, Path2D-derived master key
    material, LPH_* macro expansion, and deep per-seed polymorphism
    (opcode/slot/name/crypto/chunk/profile randomization).  See vmgen.py,
    luau_compiler.py and vmformat.py.
  legacy:
    The original source-encoding pipeline (number-to-expression rewrite,
    single-layer LCG-XOR 2-char encoding, loadstring of the decoded source
    inside a Luraph-shaped loader table).  Still used as the fallback when
    the VM compiler cannot handle a script (with --engine auto).

Generated files start with the 7LrXh Obfuscator header by default:
"-- This file was protected using 7LrXh Obfuscator v15.2 [https://voltrzi.lovable.app/]"
Pass --clone-tag to keep the older "(clone)" spelling instead.

Anti-tamper (vm engine): a fresh Path2D profile is generated per seed
(control points, analytic queries, task delay, folder name, digest), or a
stored Luraph 15.2 profile (1, 2, 3, 5, 6) with --antitamper-profile N.
The master key is derived from quantized Path2D answers (real Path2D in
Roblox, an equivalent software model elsewhere); an interlocking probe
suite (C-closure, error-line, setfenv/getfenv, scheduler cancel, folder
lifecycle, destroy-detach, spin/clock, identity) corrupts key material
silently on failure.  --no-antitamper disables profiles and probes.
"""
import argparse
import json
import random
import re
import sys
from pathlib import Path

import brand

HEADER = brand.HEADER
HEADER_EXACT = brand.HEADER_EXACT
SEED_DEFAULT = 1068386594

# --------------------------------------------------------------------------
# Lua lexer (offsets preserved; used only to rewrite number tokens safely)
# --------------------------------------------------------------------------

TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>--\[\[.*?\-\-\]\]|--[^\n]*)
  | (?P<longstr>\[(=*)\[.*?\]\1\])
  | (?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
  | (?P<number>\b0[xX][0-9a-fA-F]+|\b\d+\.\d+(?:[eE][+-]?\d+)?|\b\d+)
  | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<symbol>.)
""", re.VERBOSE | re.DOTALL)


def numbers_to_expressions(source, rng):
    out = []
    pos = 0
    for m in TOKEN_RE.finditer(source):
        if m.lastgroup != "number":
            continue
        text = m.group()
        if text.lower().startswith("0x"):
            value = int(text, 16)
        elif "." in text or "e" in text.lower():
            continue
        else:
            value = int(text)
        if value < 2 or value > 2**31:
            continue
        a = rng.randint(1, value - 1)
        b = value - a
        out.append(source[pos:m.start()])
        out.append(f"({a}+{b})")
        pos = m.end()
    out.append(source[pos:])
    return "".join(out)


# --------------------------------------------------------------------------
# Whole-source encryption (legacy engine)
# --------------------------------------------------------------------------

def encrypt(data, seed):
    state = seed
    out = bytearray()
    for byte in data:
        state = (state * 48271 + 289613977) % 2147483647
        out.append(byte ^ (state & 0xFF))
    return bytes(out)


ALPHABET = "".join(chr(c) for c in range(33, 127) if c not in (34, 92))


def encode_blob(data, seed):
    state = seed
    chars = []
    for byte in data:
        state = (state * 48271 + 289613977) % 2147483647
        enc = byte ^ (state & 0xFF)
        chars.append(ALPHABET[enc // 92])
        chars.append(ALPHABET[enc % 92])
    return "".join(chars)


def handler_name(rng):
    return rng.choice("abcdefghijklmnopqrstuvwxyz") + rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def decoy_handler(rng, name):
    """Inline table field shaped like a real v15 handler:
    name=function(T,I,U,l,z,w,_,h) if z<=NN then ... end end"""
    a = rng.randint(80, 160)
    b = a + rng.randint(1, 30)
    c = a - rng.randint(1, 20)
    r = lambda: rng.randint(10, 250)
    return (
        f"{name}=function(T,I,U,l,z,w,_,h)"
        f"if z<={a} then if z<={c} then local j=T[99](I,_);return j<128 and {r()} or {r()},I,l,j,_;"
        f"else local j=128*(h-128);return {r()},(w-128)*16384+I+j,l,U,_+3;end;"
        f"elseif z<={b} then return {r()},I,l,U,_+1;"
        f"else local q=T[99](I,1+_);return q>=128 and {r()} or {r()},I,q,U,_;end;end"
    )


def load_antitamper_profiles():
    """Profiles extracted from luraph152antitamper.lua.txt (see
    tools/extract_antitamper_profiles.py). Missing file -> no anti-tamper."""
    path = Path(__file__).with_name("antitamper_profiles.json")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data.get("profiles") or {}
    except Exception as exc:  # keep the obfuscator usable standalone
        print(f"warning: anti-tamper profiles unavailable ({exc}); continuing without it", file=sys.stderr)
        return {}


def _lua_num(value):
    return repr(value) if isinstance(value, float) else str(value)


def lua_profile(profile):
    """Emit one anti-tamper profile as a compact Lua table literal."""
    def nums(values):
        return "{" + ",".join(_lua_num(v) for v in values) + "}"
    segments = ",".join(
        "{" + ",".join(nums(pt) for pt in seg) + "}"
        for seg in profile["controlPoints"]
    )
    queries = ",".join(
        '{method="%s"%s}' % (q["method"], ',t=%s' % _lua_num(q["t"]) if "t" in q else "")
        for q in profile["queries"]
    )
    return (
        "{sample=%d,position=%s,size=%s,controlPoints={%s},queries={%s},"
        'taskDelay=%d,folderName="%s",digest="%s"}'
        % (
            profile["sample"], nums(profile["position"]), nums(profile["size"]),
            segments, queries, profile["taskDelay"], profile["folderName"], profile["digest"],
        )
    )


def build_output(transformed_source, seed, antitamper=True, antitamper_profile=None,
                 header_exact=True):
    """Legacy engine output (see module docstring)."""
    rng = random.Random(seed ^ 0x5EED)
    blob = encode_blob(transformed_source.encode("utf-8"), seed)
    third = (len(blob) + 2) // 3
    chunks = [blob[:third], blob[third:2 * third], blob[2 * third:]]
    keys = [rng.randint(900000, 999999) for _ in range(3)]
    while len(set(keys)) < 3:
        keys = [rng.randint(900000, 999999) for _ in range(3)]
    order = [0, 1, 2]
    rng.shuffle(order)
    chunk_fields = []
    for idx in order:
        delta = rng.randint(1000, 9999)
        chunk_fields.append(f'[{keys[idx] + delta}-{delta}]="{chunks[idx]}"')
    entry = rng.choice(["Ms", "Ps", "Rs", "Ks", "Ls", "Ds"])
    decoys = ",\n".join(decoy_handler(rng, handler_name(rng)) for _ in range(16))
    profile_literal = "nil"
    if antitamper:
        profiles = load_antitamper_profiles()
        if antitamper_profile is not None:
            chosen = profiles.get(str(antitamper_profile))
            if chosen is None:
                raise SystemExit(
                    f"unknown anti-tamper profile {antitamper_profile} (available: {', '.join(sorted(profiles, key=int))})"
                )
        elif profiles:
            chosen = profiles[str(rng.choice(sorted((int(k) for k in profiles))))]
        else:
            chosen = None
        if chosen is not None:
            profile_literal = lua_profile(chosen)
    template = (Path(__file__).with_name("vm.lua")).read_text(encoding="utf-8")
    replacements = {
        "__HEADER__": HEADER_EXACT if header_exact else HEADER,
        "__SEED1__": str(seed),
        "__SEED2__": str(seed),
        "__R1__": str(rng.randint(10000, 9999999)),
        "__R2__": str(rng.randint(10000, 9999999)),
        "__KEYS__": ",".join(str(k) for k in keys),
        "__ALPHABET__": ALPHABET,
        "__DECOY_FIELDS__": decoys,
        "__ENTRY__": entry,
        "__PROFILE__": profile_literal,
        "__CHUNK_FIELDS__": ",\n".join(chunk_fields),
    }
    for placeholder, value in replacements.items():
        template = template.replace(placeholder, value)
    return template


# --------------------------------------------------------------------------
# VM engine
# --------------------------------------------------------------------------

def build_vm_output(source_bytes, seed, antitamper=True, antitamper_profile=None,
                    target_size=None, header_exact=True, subchunk=True,
                    crypto_variant=None, fresh_antitamper=False):
    import luau_compiler
    import vmformat
    import vmgen

    protos, macros_used = luau_compiler.compile_source_full(source_bytes)
    profile = None
    if antitamper:
        # Default: rotate the stored workspace Luraph 15.2 profiles
        # (antitamper_profiles.json: samples 1, 2, 3, 5, 6) by seed.
        # --fresh-antitamper generates a new per-seed profile instead.
        profiles = vmformat.load_stored_profiles()
        if antitamper_profile is not None:
            chosen = profiles.get(str(antitamper_profile))
            if chosen is None:
                raise SystemExit(
                    f"unknown anti-tamper profile {antitamper_profile} "
                    f"(available: {', '.join(sorted(profiles, key=int))})")
            profile = dict(chosen)
        elif not fresh_antitamper and profiles:
            keys = sorted(profiles, key=int)
            profile = dict(profiles[keys[random.Random(seed ^ 0xA77A).randrange(len(keys))]])
        else:
            profile = vmformat.make_fresh_profile(random.Random(seed ^ 0x9E3779B9))
        if profile is not None and "qpos" not in profile:
            qpos, qtan, _ = vmformat.choose_quantization(profile)
            profile["qpos"], profile["qtan"] = qpos, qtan
    if target_size is None:
        trng = random.Random(seed ^ 0xBEEF)
        target_size = trng.randint(260000, 430000) + min(120000, len(source_bytes) * 3)
    text, _info = vmgen.build(
        protos, seed, profile=profile, target_size=target_size,
        header_exact=header_exact, subchunk=subchunk,
        antitamper=antitamper and profile is not None,
        variant=crypto_variant, macro_names=macros_used or None)
    return text


def main(argv=None):
    parser = argparse.ArgumentParser(description="LpRh Obfuscator (Luraph 15.2-shaped output)")
    parser.add_argument("input", help="input .lua file")
    parser.add_argument("-o", "--output", help="output .lua file (default: <input>.obfuscated.lua)")
    parser.add_argument("--seed", type=int, default=SEED_DEFAULT, help="encryption seed")
    parser.add_argument("--engine", choices=["auto", "vm", "legacy"], default="auto",
                        help="vm = bytecode VM engine (default in auto when parser available); "
                             "legacy = original source-encoding engine "
                             "(overridden by --new/--old when given)")
    parser.add_argument("--new", action="store_true",
                        help="our VM engine (strict) + fresh anti-tamper profile (unless "
                             "--antitamper-profile/--no-antitamper given)")
    parser.add_argument("--old", action="store_true",
                        help="original legacy engine + stored original anti-tamper profiles "
                             "(conflicts with --fresh-antitamper)")
    parser.add_argument("--no-antitamper", action="store_true",
                        help="do not embed an anti-tamper profile/probes")
    parser.add_argument("--antitamper-profile", type=int, default=None, metavar="N",
                        help="force anti-tamper profile N (1, 2, 3, 5, 6); default: vm=stored workspace profile rotated by seed, legacy=random stored")
    parser.add_argument("--fresh-antitamper", action="store_true",
                        help="generate a fresh per-seed Path2D profile instead of rotating stored workspace profiles")
    parser.add_argument("--clone-tag", action="store_true",
                        help="use the '(clone)' header spelling instead of the exact real header")
    parser.add_argument("--target-size", type=int, default=None, metavar="BYTES",
                        help="pad VM output (decoy handlers + data strings) to at least BYTES (default: randomized ~230-520 KB)")
    parser.add_argument("--no-pad", action="store_true", help="do not pad VM output size")
    parser.add_argument("--no-subchunk", action="store_true",
                        help="do not move helper handlers into a loadstring'd sub-chunk")
    parser.add_argument("--crypto-variant", type=int, choices=[0, 1, 2], default=None,
                        help="keystream variant (default: randomized by seed)")
    args = parser.parse_args(argv)

    with open(args.input, "rb") as f:
        source_bytes = f.read()
    header_exact = not args.clone_tag
    antitamper = not args.no_antitamper

    if args.new and args.old:
        parser.error("--new and --old are mutually exclusive")
    if args.old and args.fresh_antitamper:
        parser.error("--old uses stored original profiles and conflicts with --fresh-antitamper")
    engine = "legacy" if args.old else "vm" if args.new else args.engine
    fresh = ((not args.no_antitamper and args.antitamper_profile is None)
             if args.new else (False if args.old else args.fresh_antitamper))

    output = None
    if engine in ("auto", "vm"):
        try:
            output = build_vm_output(
                source_bytes, args.seed,
                antitamper=antitamper,
                antitamper_profile=args.antitamper_profile,
                target_size=0 if args.no_pad else args.target_size,
                header_exact=header_exact,
                subchunk=not args.no_subchunk,
                crypto_variant=args.crypto_variant,
                fresh_antitamper=fresh)
        except SystemExit:
            raise
        except Exception as exc:
            if engine == "vm":
                raise SystemExit(f"VM engine failed: {exc}")
            print(f"warning: VM engine unavailable/unsupported ({exc}); falling back to legacy engine",
                  file=sys.stderr)
            output = None
    if output is None:
        try:
            source_text = source_bytes.decode("utf-8", "surrogateescape")
        except Exception as exc:
            raise SystemExit(f"cannot read input as text for legacy engine: {exc}")
        rng = random.Random(args.seed)
        transformed = numbers_to_expressions(source_text, rng)
        output = build_output(transformed, args.seed,
                              antitamper=antitamper,
                              antitamper_profile=args.antitamper_profile,
                              header_exact=header_exact)

    out_path = args.output
    if not out_path:
        base = args.input.rsplit(".", 1)[0]
        out_path = base + ".obfuscated.lua"

    with open(out_path, "w", encoding="utf-8", newline="") as f:
        f.write(output)
    print(f"wrote {out_path} ({len(output)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
