#!/usr/bin/env python3
"""Static decompiler for Luraph 15.2 (clone) VM-engine outputs.

Recovers Lua source from a generated VM file without executing it:
extracts the alphabet/I seeds/master index/opcode tables, derives the
master key with the software Path2D model stored in the file (the
expected-hash field bypasses the runtime probe, exactly like the legacy
static decoder bypassed its anti-tamper profile), decrypts every proto
blob (trying all keystream variants), lazily decrypts each constant,
and decompiles the register bytecode back to Lua using the structural
outline encrypted in each proto header.

Usage:
    python decompile_vm.py obfuscated.lua -o out.lua
    python decompile_vm.py -            (read stdin, write stdout)
"""
import argparse
import ast as _ast
import re
import struct
import sys

import vmformat
from vmformat import OPS, OP_INDEX


class DecompileError(Exception):
    pass


# ---------------------------------------------------------------------------
# Integer expression evaluation (chunk keys / I table spellings)
# ---------------------------------------------------------------------------

def eval_int_expr(expr):
    tree = _ast.parse(expr.strip(), mode="eval")

    def ev(n):
        if isinstance(n, _ast.Expression):
            return ev(n.body)
        if isinstance(n, _ast.Constant):
            if isinstance(n.value, bool) or not isinstance(n.value, int):
                raise DecompileError(f"bad int expr {expr!r}")
            return n.value
        if isinstance(n, _ast.UnaryOp) and isinstance(n.op, _ast.USub):
            return -ev(n.operand)
        if isinstance(n, _ast.BinOp):
            a, b = ev(n.left), ev(n.right)
            if isinstance(n.op, _ast.Add):
                return a + b
            if isinstance(n.op, _ast.Sub):
                return a - b
            if isinstance(n.op, _ast.Mult):
                return a * b
            if isinstance(n.op, _ast.Mod):
                return a % b
            raise DecompileError(f"bad int op in {expr!r}")
        raise DecompileError(f"bad int expr {expr!r}")

    return ev(tree)


def split_top_level(s):
    parts, depth, cur = [], 0, []
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur)); cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return parts


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

class CloneVmFile:
    def __init__(self, text):
        self.text = text
        m = re.search(r'local _A="([^"]*)"', text)
        if not m:
            raise DecompileError("alphabet not found")
        self.alphabet = m.group(1)
        self.rev = {c: i for i, c in enumerate(self.alphabet)}
        # the I seed table is the first I={...} whose entries all evaluate
        # as integers (decoy handlers may contain lookalike local tables)
        self.i_vals = None
        for mi in re.finditer(r"\bI=\{([^}]*)\}", text):
            try:
                vals = [eval_int_expr(p) for p in split_top_level(mi.group(1)) if p.strip()]
            except Exception:
                continue
            if len(vals) >= 4:
                self.i_vals = vals
                break
        if self.i_vals is None:
            raise DecompileError("I table not found")
        if len(self.i_vals) < 4:
            raise DecompileError("I table too short")
        self.base_seed = self.i_vals[0] & vmformat.MASK32
        self.expected_hash = self.i_vals[1] & vmformat.MASK32
        self.salt = self.i_vals[3] & vmformat.MASK32
        self.has_profile = re.search(r"=\{sample=\d+,position=", text) is not None
        # index field: name={{nonce,{keys}},{nonce,{keys}},...}
        self.index = self._find_index()
        self.byte_to_state = self._find_perm()
        self.state_to_logical = self._find_s2l()
        self.chunk_fields = {}
        for m in re.finditer(r'\[([^\]]+)\]\s*=\s*"((?:\\.|[^"\\])*)"', text):
            try:
                key = eval_int_expr(m.group(1))
            except Exception:
                continue
            raw = m.group(2).replace('\\"', '"').replace("\\\\", "\\")
            self.chunk_fields[key] = raw
        # master key
        if self.has_profile:
            self.master = (self.base_seed ^ self.expected_hash) & vmformat.MASK32
        else:
            self.master = vmformat.mix32(self.base_seed ^ self.salt)
        self.variant = None
        self.protos = None

    def _find_index(self):
        for m in re.finditer(r"([A-Za-z_]\w*)=\{((?:\{\d+,\{[\d,]+\}\},?)+)\}", self.text):
            body = m.group(2)
            entries = []
            ok = True
            for em in re.finditer(r"\{(\d+),\{([\d,]*)\}\}", body):
                nonce = int(em.group(1))
                keys = [int(k) for k in em.group(2).split(",") if k]
                entries.append((nonce, keys))
            if entries and ok:
                # sanity: every key must resolve to a chunk field later; accept first plausible
                return entries
        raise DecompileError("proto index not found")

    def _int_tables(self):
        for m in re.finditer(r"([A-Za-z_]\w*)=\{((?:\d+,){2,}\d+)\}", self.text):
            vals = [int(x) for x in m.group(2).split(",")]
            yield m.group(1), vals

    def _find_perm(self):
        # runtime perm is referenced from the parse handler: T.<name>[_ob+1]
        m = re.search(r"T\.([A-Za-z_]\w*)\[_ob\+1\]", self.text)
        if m:
            name = m.group(1)
            for n, vals in self._int_tables():
                if n == name and len(vals) == 256:
                    return vals
        for n, vals in self._int_tables():
            if len(vals) == 256:
                return vals
        raise DecompileError("opcode perm table not found")

    def _find_s2l(self):
        for n, vals in self._int_tables():
            if len(vals) == len(OPS) + 1 and sorted(vals) == list(range(len(OPS) + 1)):
                return vals
        raise DecompileError("state->logical table not found")

    def decode_alphabet(self, enc):
        out = bytearray()
        base = len(self.alphabet)
        if len(enc) % 2:
            raise DecompileError("odd encoded blob")
        for i in range(0, len(enc), 2):
            hi = self.rev.get(enc[i]); lo = self.rev.get(enc[i + 1])
            if hi is None or lo is None:
                raise DecompileError("bad alphabet char")
            out.append(hi * base + lo)
        return bytes(out)

    def load_protos(self):
        blobs = []
        for nonce, keys in self.index:
            parts = []
            for k in keys:
                piece = self.chunk_fields.get(k)
                if piece is None:
                    raise DecompileError(f"chunk field {k} missing")
                parts.append(piece)
            blobs.append((nonce, self.decode_alphabet("".join(parts))))
        last_err = None
        for variant in (0, 1, 2):
            try:
                protos = []
                for nonce, blob in blobs:
                    pkey = vmformat.mix32(self.master ^ nonce)
                    plain = vmformat.keystream(blob, pkey, variant)
                    proto = vmformat.deserialize_proto(plain)
                    # validate: kblob consumption + outline present
                    if len(proto["kblob"]) != sum(proto["klen"]):
                        raise DecompileError("kblob size mismatch")
                    proto["_key"] = pkey
                    protos.append(proto)
                # validate opcode bytes map to known logical ops
                for proto in protos:
                    for ob, *_ in proto["code"]:
                        st = self.byte_to_state[ob]
                        if self.state_to_logical[st] >= len(OPS):
                            raise DecompileError("bad opcode byte")
                self.variant = variant
                self.protos = protos
                return protos
            except Exception as exc:
                last_err = exc
                continue
        raise DecompileError(f"proto decryption failed for all variants: {last_err}")


# ---------------------------------------------------------------------------
# Lua literal rendering
# ---------------------------------------------------------------------------

def lua_literal(v):
    if v is None:
        return "nil"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, str):
        raw = v.encode("utf-8", "surrogateescape")
        out = ['"']
        for byte in raw:
            if byte == 34:
                out.append('\\"')
            elif byte == 92:
                out.append("\\\\")
            elif byte == 10:
                out.append("\\n")
            elif byte == 13:
                out.append("\\r")
            elif byte == 9:
                out.append("\\t")
            elif 32 <= byte < 127:
                out.append(chr(byte))
            else:
                out.append(f"\\{byte:03d}")
        out.append('"')
        return "".join(out)
    f = float(v)
    if f != f:
        return "(0/0)"
    if f == float("inf"):
        return "(1/0)"
    if f == float("-inf"):
        return "(-1/0)"
    if f == int(f) and abs(f) < 1e15:
        return str(int(f))
    return repr(f)


def rk_str(proto_consts, operand):
    if operand >= 0:
        return f"R[{operand + 1}]"
    return lua_literal(proto_consts[-operand - 1])


# ---------------------------------------------------------------------------
# Decompiler
# ---------------------------------------------------------------------------

class Decompiler:
    def __init__(self, vmfile):
        self.vm = vmfile
        self.protos = vmfile.load_protos()
        self.variant = vmfile.variant
        # decrypt all constants eagerly (static decode)
        self.consts = []
        for proto in self.protos:
            self.consts.append([
                vmformat.decrypt_const(proto, i, proto["_key"], self.variant)
                for i in range(len(proto["koff"]))])

    def logical_op(self, ob):
        st = self.vm.byte_to_state[ob]
        li = self.vm.state_to_logical[st]
        if li >= len(OPS):
            raise DecompileError("noop opcode in code (internal error)")
        return OPS[li]

    def decompile_root(self):
        lines = ["local __env = (getfenv and getfenv(1)) or _G"]
        lines.extend(self.decompile_proto(0, root=True, indent=""))
        return "\n".join(lines) + "\n"

    def decompile_proto(self, pid, root=False, upval_exprs=None, indent=""):
        proto = self.protos[pid]
        code = proto["code"]
        consts = self.consts[pid]
        lines = []
        # frame setup (function(...) form for non-root; root is a chunk body)
        if not root:
            sig = "function(...)"
            lines.append(indent + sig)
            inner = indent + "    "
        else:
            inner = indent
        lines.append(inner + "local R = {}")
        lines.append(inner + "local _top = 0")
        lines.append(inner + "local _a = {...}")
        for i in range(proto["np"]):
            lines.append(inner + f"R[{i + 1}] = _a[{i + 1}]")
        for r in proto["boxed"]:
            lines.append(inner + f"R[{r + 1}] = {{v = R[{r + 1}]}}")
        lines.append(inner + "local V = {n = math.max(select(\"#\", ...) - %d, 0)}" % proto["np"])
        lines.append(inner + "for _i = 1, V.n do V[_i] = _a[%d + _i] end" % proto["np"])
        ctxs = []
        lines.extend(self.emit_items(proto, pid, proto["outline"], inner, ctxs))
        # trailing instructions (final RETURN), unless the body already
        # ends with a top-level return (Lua requires return to be last)
        last = proto["outline"][-1] if proto["outline"] else None
        ends_return = False
        if last and last["k"] == "stmt" and last["e"] > last["s"]:
            lob = code[last["e"] - 1][0]
            ends_return = self.logical_op(lob) in ("RETURN", "TAILCALL")
        if not ends_return:
            lines.extend(self.emit_range(proto, pid, _items_end(proto["outline"]), len(code), inner, ctxs))
        if not root:
            lines.append(indent + "end")
        return lines

    # -- ranges ---------------------------------------------------------------
    def emit_items(self, proto, pid, items, ind, ctxs):
        out = []
        for it in items:
            out.extend(self.emit_item(proto, pid, it, ind, ctxs))
        return out

    def emit_item(self, proto, pid, it, ind, ctxs):
        code = proto["code"]
        k = it["k"]
        if k == "stmt":
            return self.emit_range(proto, pid, it["s"], it["e"], ind, ctxs)
        if k == "if":
            out = []
            out.extend(self.emit_range(proto, pid, it["cond_s"], it["testpc"], ind, ctxs))
            _ob, a, _b, c = code[it["testpc"]]
            cond = f"R[{a + 1}]" if c else f"(not R[{a + 1}])"
            out.append(ind + f"if {cond} then")
            out.extend(self.emit_items(proto, pid, it["then"], ind + "    ", ctxs))
            if it["else"]:
                out.append(ind + "else")
                out.extend(self.emit_items(proto, pid, it["else"], ind + "    ", ctxs))
            out.append(ind + "end")
            return out
        if k == "while":
            out = [ind + "while true do"]
            out.extend(self.emit_range(proto, pid, it["cond_s"], it["testpc"], ind + "    ", ctxs))
            _ob, a, _b, c = code[it["testpc"]]
            # TEST C=1 (compiler): exit loop when cond falsy
            out.append(ind + f"    if not R[{a + 1}] then break end")
            ctx = {"break": it["break_pc"], "continue": it["continue_pc"], "kind": "while",
                   "cond_range": (it["cond_s"], it["testpc"]), "test_reg": a}
            out.extend(self.emit_items(proto, pid, it["body"], ind + "    ", ctxs + [ctx]))
            out.append(ind + "end")
            return out
        if k == "repeat":
            out = [ind + "while true do"]
            ctx = {"break": it["loop_end"], "continue": it["continue_pc"], "kind": "repeat",
                   "cond_range": (it["cond_s"], it["testpc"]),
                   "test_reg": code[it["testpc"]][1]}
            out.extend(self.emit_items(proto, pid, it["body"], ind + "    ", ctxs + [ctx]))
            out.extend(self.emit_range(proto, pid, it["cond_s"], it["testpc"], ind + "    ", ctxs + [ctx]))
            out.append(ind + f"    if R[{ctx['test_reg'] + 1}] then break end")
            out.append(ind + "end")
            return out
        if k == "fornum":
            out = []
            out.extend(self.emit_range(proto, pid, it["init_s"], it["init_e"], ind, ctxs))
            out.append(ind + "while true do")
            out.append(ind + "    if (R[%d] > 0 and R[%d] > R[%d]) or (R[%d] <= 0 and R[%d] < R[%d]) then break end"
                       % (it["step"] + 1, it["idx"] + 1, it["limit"] + 1,
                          it["step"] + 1, it["idx"] + 1, it["limit"] + 1))
            out.extend(self.emit_range(proto, pid, it["body_start"], it["body_start"] + 1, ind + "    ", ctxs))
            ctx = {"break": it["break_pc"], "continue": it["inc_s"], "kind": "fornum",
                   "inc_range": (it["inc_s"], it["inc_e"])}
            out.extend(self.emit_items(proto, pid, it["body"], ind + "    ", ctxs + [ctx]))
            out.extend(self.emit_range(proto, pid, it["inc_s"], it["inc_e"], ind + "    ", ctxs))
            out.append(ind + "end")
            return out
        if k == "forin":
            out = []
            out.extend(self.emit_range(proto, pid, it["init_s"], it["init_e"], ind, ctxs))
            out.append(ind + "while true do")
            out.extend(self.emit_range(proto, pid, it["top_pc"], it["top_pc"] + 1, ind + "    ", ctxs))
            out.append(ind + f"    if R[{it['vars_base'] + 1}] == nil then break end")
            ctx = {"break": it["break_pc"], "continue": it["continue_pc"] if "continue_pc" in it else it["top_pc"],
                   "kind": "forin"}
            out.extend(self.emit_items(proto, pid, it["body"], ind + "    ", ctxs + [ctx]))
            out.append(ind + "end")
            return out
        raise DecompileError(f"unknown outline item {k}")

    def emit_range(self, proto, pid, start, end, ind, ctxs):
        code = proto["code"]
        consts = self.consts[pid]
        out = []
        pc = start
        while pc < end:
            ob, a, b, c = code[pc]
            op = self.logical_op(ob)
            if op == "TEST":
                # TEST + JMP pair (expr-level forward jumps only in ranges)
                if pc + 1 >= end:
                    raise DecompileError(f"TEST at end of range pc={pc}")
                ob2, _a2, b2, _c2 = code[pc + 1]
                if self.logical_op(ob2) != "JMP":
                    raise DecompileError(f"TEST not followed by JMP at pc={pc}")
                target = (pc + 1) + b2
                cond = f"R[{a + 1}]" if c else f"(not R[{a + 1}])"
                # then-branch is fallthrough when truthiness == C
                then_end = target
                else_range = None
                after = target
                if target - 1 >= pc + 2 and target <= end:
                    pob, _pa, pb, _pc_ = code[target - 1]
                    if self.logical_op(pob) == "JMP":
                        et = (target - 1) + pb
                        if target < et <= end:
                            then_end = target - 1
                            else_range = (target, et)
                            after = et
                out.append(ind + f"if {cond} then")
                out.extend(self.emit_range(proto, pid, pc + 2, then_end, ind + "    ", ctxs))
                if else_range:
                    out.append(ind + "else")
                    out.extend(self.emit_range(proto, pid, else_range[0], else_range[1], ind + "    ", ctxs))
                out.append(ind + "end")
                pc = after
                continue
            if op == "JMP":
                target = pc + b
                hit = self._loop_jump(proto, pid, target, ind, ctxs)
                if hit is not None:
                    out.extend(hit)
                    pc += 1
                    continue
                if pc < target <= end:
                    pc = target
                    continue
                raise DecompileError(f"unhandled JMP at pc={pc} -> {target}")
            stmt, pc = self.emit_instr(proto, pid, pc, ind, ctxs)
            out.extend(stmt)
        return out

    def _loop_jump(self, proto, pid, target, ind, ctxs):
        for ctx in reversed(ctxs):
            if target == ctx.get("break"):
                return [ind + "break"]
            if target == ctx.get("continue"):
                if ctx["kind"] == "fornum":
                    out = self.emit_range(proto, pid, ctx["inc_range"][0], ctx["inc_range"][1], ind, ctxs)
                    out.append(ind + "continue")
                    return out
                if ctx["kind"] == "repeat":
                    cs, ce = ctx["cond_range"]
                    out = self.emit_range(proto, pid, cs, ce, ind, ctxs)
                    out.append(ind + f"if R[{ctx['test_reg'] + 1}] then break end")
                    out.append(ind + "continue")
                    return out
                return [ind + "continue"]
        return None

    # -- single instructions ----------------------------------------------------
    def emit_instr(self, proto, pid, pc, ind, ctxs):
        code = proto["code"]
        consts = self.consts[pid]
        ob, a, b, c = code[pc]
        op = self.logical_op(ob)
        nxt = pc + 1
        Rk = lambda o: rk_str(consts, o)
        if op == "LOADK":
            return [ind + f"R[{a + 1}] = {lua_literal(consts[b])}"], nxt
        if op == "LOADBOOL":
            nxt = pc + 1 + c
            return [ind + f"R[{a + 1}] = {'true' if b else 'false'}"], nxt
        if op == "LOADNIL":
            parts = ", ".join(f"R[{a + 1 + i}]" for i in range(b))
            nils = ", ".join("nil" for _ in range(b))
            return [ind + f"{parts} = {nils}"], nxt
        if op == "MOVE":
            if a == b:
                return [], nxt
            return [ind + f"R[{a + 1}] = R[{b + 1}]"], nxt
        if op == "GETUPVAL":
            return [ind + f"R[{a + 1}] = _up{b + 1}.v"], nxt
        if op == "SETUPVAL":
            return [ind + f"_up{a + 1}.v = R[{b + 1}]"], nxt
        if op == "GETBOX":
            return [ind + f"R[{a + 1}] = R[{b + 1}].v"], nxt
        if op == "SETBOX":
            return [ind + f"R[{a + 1}].v = R[{b + 1}]"], nxt
        if op == "MAKECELL":
            return [ind + f"R[{a + 1}] = {{v = R[{b + 1}]}}"], nxt
        if op == "GETGLOBAL":
            return [ind + f"R[{a + 1}] = __env[{lua_literal(consts[b])}]"], nxt
        if op == "SETGLOBAL":
            return [ind + f"__env[{lua_literal(consts[b])}] = R[{a + 1}]"], nxt
        if op == "GETTABLE":
            return [ind + f"R[{a + 1}] = R[{b + 1}][{Rk(c)}]"], nxt
        if op == "SETTABLE":
            return [ind + f"R[{a + 1}][{Rk(b)}] = R[{c + 1}]"], nxt
        if op == "NEWTABLE":
            return [ind + f"R[{a + 1}] = {{}}"], nxt
        if op == "SELF":
            return [ind + f"local _o = R[{a + 1}]",
                    ind + f"R[{a + 1}] = _o[{Rk(b)}]",
                    ind + f"R[{a + 2}] = _o"], nxt
        arith = {"ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/", "FLOORDIV": "//",
                 "MOD": "%", "POW": "^"}
        if op in arith:
            return [ind + f"R[{a + 1}] = ({Rk(b)}) {arith[op]} ({Rk(c)})"], nxt
        if op == "UNM":
            return [ind + f"R[{a + 1}] = -(R[{b + 1}])"], nxt
        if op == "NOT":
            return [ind + f"R[{a + 1}] = (not R[{b + 1}])"], nxt
        if op == "LEN":
            return [ind + f"R[{a + 1}] = #R[{b + 1}]"], nxt
        if op == "CONCAT":
            return [ind + f"R[{a + 1}] = ({Rk(b)}) .. ({Rk(c)})"], nxt
        cmpops = {"EQB": "==", "NEB": "~=", "LTB": "<", "LEB": "<=", "GTB": ">", "GEB": ">="}
        if op in cmpops:
            return [ind + f"R[{a + 1}] = ({Rk(b)}) {cmpops[op]} ({Rk(c)})"], nxt
        if op == "TOSTR":
            return [ind + f"R[{a + 1}] = tostring(R[{a + 1}])"], nxt
        if op == "VARARG":
            if b == 0:
                return [ind + f"for _i = 1, V.n do R[{a + 1} + _i - 1] = V[_i] end",
                        ind + f"_top = {a} + V.n"], nxt
            parts = [f"R[{a + 1 + i}] = V[{i + 1}]" for i in range(b - 1)]
            return [ind + p for p in parts], nxt
        if op == "PACK":
            if c == 0:
                cnt = "(_top - %d)" % b
            else:
                cnt = str(c)
            return [ind + f"local _p = {{n = {cnt}}}",
                    ind + f"for _i = 1, {cnt} do _p[_i] = R[{b + 1} + _i - 1] end",
                    ind + f"R[{a + 1}] = _p"], nxt
        if op == "ITERSEL":
            sel = ("(function(_p) if _p.n == 1 then local _v = _p[1]; "
                   "if type(_v) == \"table\" or type(_v) == \"userdata\" then local _f, _s, _c = pairs(_v); return {f = _f, s = _s, c = _c, x = {}} "
                   "elseif type(_v) == \"function\" then return {f = _v, x = {}} "
                   "else error(\"attempt to iterate over a \" .. type(_v) .. \" value\") end end "
                   "local _x = {}; for _i = 4, _p.n do _x[#_x + 1] = _p[_i] end; "
                   "return {f = _p[1], s = _p[2], c = _p[3], x = _x} end)")
            return [ind + f"R[{a + 1}] = {sel}(R[{b + 1}])"], nxt
        if op == "TFORCALL":
            lines = [ind + "local _s = R[%d]" % (b + 1),
                     ind + "local _p = table.pack(_s.f(_s.s, _s.c, unpack(_s.x, 1, #_s.x)))",
                     ind + "_s.c = _p[1]"]
            for i in range(c):
                lines.append(ind + f"R[{a + 1 + i}] = _p[{i + 1}]")
            return lines, nxt
        if op == "SETLISTM":
            if b == 0:
                cnt = f"(_top - {a + 1})"
            else:
                cnt = str(b)
            return [ind + f"for _i = 0, {cnt} - 1 do R[{a + 1}][{c} + _i] = R[{a + 2} + _i] end"], nxt
        if op == "CALL":
            return self._emit_call(proto, pid, pc, ind, tail=False), nxt
        if op == "TAILCALL":
            return self._emit_call(proto, pid, pc, ind, tail=True), nxt
        if op == "RETURN":
            if b == 0:
                return [ind + f"return unpack(R, {a + 1}, _top)"], nxt
            vals = ", ".join(f"R[{a + 1 + i}]" for i in range(b - 1))
            return [ind + f"return {vals}"], nxt
        if op == "CLOSURE":
            # B is the global proto id of the child
            child_id = b
            child_proto = self.protos[child_id]
            # wrapper binds this proto's upvalue cells by name
            binds = []
            for ui, (kind, idx) in enumerate(child_proto["upv"]):
                if kind == 0:
                    expr = f"R[{idx + 1}]"
                else:
                    expr = f"_up{idx + 1}"
                binds.append(f"local _up{ui + 1} = {expr}")
            child_lines = self.decompile_proto(child_id, root=False, indent=ind + "        ")
            body = " ".join(binds)
            wrapper = [ind + f"R[{a + 1}] = (function() {body} return " +
                       "\n".join(child_lines) + " end)()"]
            return wrapper, nxt
        raise DecompileError(f"unhandled op {op} at pc={pc} pid={pid}")

    def _call_args_str(self, proto, a, b):
        if b == 0:
            return f"unpack(R, {a + 2}, _top)"
        return ", ".join(f"R[{a + 2 + i}]" for i in range(b - 1))

    def _emit_call(self, proto, pid, pc, ind, tail):
        ob, a, b, c = proto["code"][pc]
        args = self._call_args_str(proto, a, b)
        if tail:
            return [ind + f"return R[{a + 1}]({args})"]
        lines = [ind + f"local _p = table.pack(R[{a + 1}]({args}))"]
        if c == 0:
            lines.append(ind + f"for _i = 1, _p.n do R[{a + 1} + _i - 1] = _p[_i] end")
            lines.append(ind + f"_top = {a} + _p.n")
        else:
            for i in range(c - 1):
                lines.append(ind + f"R[{a + 1 + i}] = _p[{i + 1}]")
        return lines


def _item_end(it):
    k = it["k"]
    if k == "stmt":
        return it["e"]
    if k == "if":
        return max(it["end"], _items_end(it["then"]), _items_end(it["else"]))
    return max(it.get("loop_end", 0), _items_end(it.get("body", [])))


def _items_end(items):
    m = 0
    for it in items:
        m = max(m, _item_end(it))
    return m


def decompile(text):
    vm = CloneVmFile(text)
    dec = Decompiler(vm)
    return dec.decompile_root()


def main(argv=None):
    p = argparse.ArgumentParser(description="Static decompiler for Luraph 15.2 (clone) VM outputs")
    p.add_argument("input", help="obfuscated .lua file, or - for stdin")
    p.add_argument("-o", "--output", help="output .lua file (default: stdout)")
    args = p.parse_args(argv)
    if args.input == "-":
        text = sys.stdin.read()
    else:
        text = open(args.input, "r", encoding="utf-8", errors="surrogateescape").read()
    try:
        out = decompile(text)
    except DecompileError as exc:
        print(f"decompile failed: {exc}", file=sys.stderr)
        return 1
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
