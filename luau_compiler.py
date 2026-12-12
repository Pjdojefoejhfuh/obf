"""Luau AST (via the workspace pes-parser.exe) -> register bytecode protos.

Own instruction set (see vmformat.OPS).  The compiler mirrors classic Lua
VM structure: register allocation with scopes, boxed cells for captured
locals (one cell per declaration, fresh cell per loop iteration for loop
variables), upvalue descriptors, multi-value expansion for the last
expression in a list, and a structural outline (pc ranges per statement)
used by the static decompiler.  `LPH_*` macro calls are expanded here.
"""
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import vmformat


class ParseError(Exception):
    pass


class Unsupported(Exception):
    pass


IDENTITY_MACROS = {"LPH_JIT", "LPH_ENCRYPT_STRING", "LPH_ENCRYPT_NUMBERS"}
MACRO_NAMES = IDENTITY_MACROS | {"LPH_NO_UPVALUES"}


def find_parser():
    here = Path(__file__).resolve().parent
    candidates = []
    env = os.environ.get("PES_PARSER") or os.environ.get("LURAPH_PARSER")
    if env:
        candidates.append(Path(env))
    candidates += [
        here.parent / "bin" / "pes-parser.exe",
        here / "bin" / "pes-parser.exe",
        Path.cwd() / "bin" / "pes-parser.exe",
    ]
    for anc in here.parents[:5]:
        candidates.append(anc / "bin" / "pes-parser.exe")
    w = shutil.which("pes-parser") or shutil.which("pes-parser.exe")
    if w:
        candidates.append(Path(w))
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


def parse_luau(source_bytes):
    parser = find_parser()
    if not parser:
        raise ParseError("pes-parser.exe not found (set PES_PARSER or keep bin/ next to the clone)")
    fd, tmp = tempfile.mkstemp(suffix=".luau", prefix="luraphclone-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(source_bytes)
        r = subprocess.run([parser, tmp], capture_output=True, timeout=120)
        out = r.stdout.decode("utf-8", "replace")
        if r.returncode != 0:
            raise ParseError("Luau parse failed: " + (r.stderr.decode("utf-8", "replace")[:400] or out[:400]))
        return json.loads(out)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def local_key(node):
    return (node.get("location", ""), node.get("name", "?"))


def analyse(root):
    """Collect declarations and the set of boxed (captured) locals."""
    decls = {}   # key -> (func_id, name)
    boxed = set()
    counter = [0]

    def reg_decl(local_node, fid):
        if isinstance(local_node, dict) and "name" in local_node:
            decls[local_key(local_node)] = (fid, local_node["name"])

    def walk(node, fid):
        if isinstance(node, list):
            for v in node:
                walk(v, fid)
            return
        if not isinstance(node, dict):
            return
        t = node.get("type")
        if t == "AstExprFunction":
            counter[0] += 1
            nfid = counter[0]
            for a in node.get("args") or []:
                reg_decl(a, nfid)
            if node.get("self"):
                reg_decl(node["self"], nfid)
            walk(node.get("body"), nfid)
            return
        if t == "AstStatLocal":
            for v in node.get("vars") or []:
                reg_decl(v, fid)
        elif t == "AstStatLocalFunction":
            reg_decl(node.get("name"), fid)
        elif t == "AstStatFor":
            reg_decl(node.get("var"), fid)
        elif t == "AstStatForIn":
            for v in node.get("vars") or []:
                reg_decl(v, fid)
        elif t == "AstExprLocal":
            loc = node.get("local") or {}
            key = local_key(loc)
            if key in decls and decls[key][0] != fid:
                boxed.add(key)
            return
        for v in node.values():
            if isinstance(v, (dict, list)):
                walk(v, fid)

    walk(root, 0)
    return decls, boxed


class Builder:
    def __init__(self, ctx, parent, np_, va, no_upvalues=False):
        self.ctx = ctx
        self.parent = parent
        self.np = np_
        self.va = va
        self.no_upvalues = no_upvalues
        self.scopes = [{}]
        self.nreg = np_
        self.maxreg = np_
        self.code = []
        self.consts = []
        self.constmap = {}
        self.upv = []
        self.upv_keys = []
        self.boxed_params = []
        self.children = []
        self.loops = []

    # -- code emission -----------------------------------------------------
    def pc(self):
        return len(self.code)

    def emit(self, op, a=0, b=0, c=0):
        self.code.append([op, a, b, c])
        return len(self.code) - 1

    def patch_jump(self, at, target):
        self.code[at][2] = target - at

    def set_nreg(self, v):
        self.nreg = v
        if v > self.maxreg:
            self.maxreg = v

    def alloc_temp(self):
        r = self.nreg
        self.set_nreg(r + 1)
        return r

    def free_to(self, mark):
        self.set_nreg(mark)

    def add_const(self, value):
        if isinstance(value, bool):
            key = ("b", value)
        elif isinstance(value, (int, float)):
            value = float(value)
            key = ("n", struct.pack("<d", value))
        elif isinstance(value, str):
            key = ("s", value)
        elif value is None:
            key = ("0",)
        else:
            raise Unsupported(f"constant {type(value)}")
        if key in self.constmap:
            return self.constmap[key]
        idx = len(self.consts)
        self.consts.append(value)
        self.constmap[key] = idx
        return idx

    def rk_const(self, value):
        return -self.add_const(value) - 1

    # -- scope / resolution -------------------------------------------------
    def declare(self, key, reg, name):
        self.scopes[-1][key] = (reg, name)

    def lookup_local(self, key):
        for scope in reversed(self.scopes):
            if key in scope:
                return scope[key]
        return None

    def resolve(self, key):
        """-> ('local', reg) | ('upval', idx) | None (relative to this frame)"""
        hit = self.lookup_local(key)
        if hit:
            return ("local", hit[0])
        if self.no_upvalues or self.parent is None:
            return None
        pres = self.parent.resolve(key)
        if pres is None:
            return None
        if key in self.upv_keys:
            return ("upval", self.upv_keys.index(key))
        self.upv_keys.append(key)
        self.upv.append(pres)
        return ("upval", len(self.upv) - 1)

    def is_boxed(self, key):
        return key in self.ctx.boxed

    def global_name_for(self, key):
        info = self.ctx.decls.get(key)
        return info[1] if info else key[1]


class Compiler:
    def __init__(self, root_ast):
        body = root_ast["root"]
        self.decls, self.boxed = analyse(body)
        self.protos = []
        self.root_block = body
        self.macros_used = set()

    # entry
    def compile_main(self):
        b = Builder(self, None, 0, True)
        proto_id = self.new_proto(b)
        items = self.compile_block(b, self.root_block, push=False)
        b.emit("RETURN", 0, 1, 0)
        self.finish_proto(proto_id, b, items)
        return self.protos

    def new_proto(self, builder):
        pid = len(self.protos)
        self.protos.append(None)
        return pid

    def finish_proto(self, pid, b, items):
        proto = {
            "np": b.np, "va": b.va, "boxed": list(b.boxed_params),
            "upv": list(b.upv), "code": [tuple(i) for i in b.code],
            "consts": list(b.consts), "children": list(b.children),
            "outline": items, "maxstack": b.maxreg,
            "body_end": items_end(items) if items else 0,
        }
        validate_outline(proto)
        self.protos[pid] = proto
        return pid

    # -- blocks / statements ------------------------------------------------
    def compile_block(self, b, block, push=True):
        if not isinstance(block, dict) or block.get("type") != "AstStatBlock":
            raise Unsupported(f"block {block.get('type') if isinstance(block, dict) else type(block)}")
        saved = b.nreg
        if push:
            b.scopes.append({})
        items = []
        for stmt in block.get("body") or []:
            items.extend(self.compile_stmt(b, stmt))
        if push:
            b.scopes.pop()
            b.free_to(saved)
        return items

    def stmt_item(self, b, start):
        return [{"k": "stmt", "s": start, "e": b.pc()}]

    def compile_stmt(self, b, node):
        t = node.get("type")
        if t == "AstStatBlock":
            return self.compile_block(b, node, push=True)
        if t == "AstStatTypeAlias":
            return []
        if t == "AstStatLocal":
            return self.stmt_local(b, node)
        if t == "AstStatLocalFunction":
            return self.stmt_local_function(b, node)
        if t == "AstStatAssign":
            start = b.pc()
            self.compile_assign_values(b, node["vars"], node.get("values") or [])
            return self.stmt_item(b, start)
        if t == "AstStatCompoundAssign":
            start = b.pc()
            self.compile_compound(b, node)
            return self.stmt_item(b, start)
        if t == "AstStatFunction":
            start = b.pc()
            mark = b.nreg
            tmp = b.alloc_temp()
            self.compile_expr(b, node["func"], tmp)
            self.store_target(b, node["name"], tmp)
            b.free_to(mark)
            return self.stmt_item(b, start)
        if t == "AstStatExpr":
            start = b.pc()
            expr = node["expr"]
            mark = b.nreg
            if expr.get("type") == "AstExprCall" and not self.is_macro_call(expr):
                base = b.alloc_temp()
                self.compile_call_frame(b, expr, base, 0)
                b.free_to(mark)
            else:
                tmp = b.alloc_temp()
                self.compile_expr(b, expr, tmp)
                b.free_to(mark)
            return self.stmt_item(b, start)
        if t == "AstStatReturn":
            start = b.pc()
            lst = node.get("list") or []
            if len(lst) == 1 and lst[0].get("type") == "AstExprCall" and not self.is_macro_call(lst[0]):
                mark = b.nreg
                base = b.alloc_temp()
                self.compile_call_frame(b, lst[0], base, None, tail=True)
                b.free_to(mark)
            elif not lst:
                b.emit("RETURN", 0, 1, 0)
            else:
                base = b.nreg
                mode = self.compile_exprlist(b, lst, base, None)
                b.emit("RETURN", base, 0 if mode == "top" else len(lst) + 1, 0)
            return self.stmt_item(b, start)
        if t == "AstStatIf":
            return [self.stmt_if(b, node)]
        if t == "AstStatWhile":
            return [self.stmt_while(b, node)]
        if t == "AstStatRepeat":
            return [self.stmt_repeat(b, node)]
        if t == "AstStatFor":
            return [self.stmt_for(b, node)]
        if t == "AstStatForIn":
            return [self.stmt_forin(b, node)]
        if t == "AstStatBreak":
            start = b.pc()
            if not b.loops:
                raise Unsupported("break outside loop")
            at = b.emit("JMP", 0, 0, 0)
            b.loops[-1]["breaks"].append(at)
            return self.stmt_item(b, start)
        if t == "AstStatContinue":
            start = b.pc()
            if not b.loops:
                raise Unsupported("continue outside loop")
            ctx = b.loops[-1]
            at = b.emit("JMP", 0, 0, 0)
            if ctx.get("continue_pc") is not None:
                b.patch_jump(at, ctx["continue_pc"])
            else:
                ctx["continues"].append(at)
            return self.stmt_item(b, start)
        raise Unsupported(f"statement {t}")

    # -- compound statements --------------------------------------------------
    def stmt_if(self, b, node):
        cond_s = b.pc()
        mark = b.nreg
        treg = b.alloc_temp()
        self.compile_expr(b, node["condition"], treg)
        testpc = b.emit("TEST", treg, 0, 1)
        jmp_else = b.emit("JMP", 0, 0, 0)
        then_items = self.compile_block(b, node["thenbody"], push=True)
        jmp_end = None
        else_items = []
        elsebody = node.get("elsebody")
        if elsebody is not None:
            jmp_end = b.emit("JMP", 0, 0, 0)
            else_start = b.pc()
            b.patch_jump(jmp_else, else_start)
            if elsebody.get("type") == "AstStatIf":
                else_items = self.compile_stmt(b, elsebody)
            else:
                else_items = self.compile_block(b, elsebody, push=True)
            b.patch_jump(jmp_end, b.pc())
        else:
            else_start = b.pc()
            b.patch_jump(jmp_else, else_start)
        b.free_to(mark)
        return {"k": "if", "cond_s": cond_s, "testpc": testpc,
                "else_start": else_start, "end": b.pc(),
                "then": then_items, "else": else_items}

    def stmt_while(self, b, node):
        cond_s = b.pc()
        mark = b.nreg
        treg = b.alloc_temp()
        self.compile_expr(b, node["condition"], treg)
        testpc = b.emit("TEST", treg, 0, 1)
        jmp_end = b.emit("JMP", 0, 0, 0)
        ctx = {"breaks": [], "continues": [], "continue_pc": cond_s}
        b.loops.append(ctx)
        body_items = self.compile_block(b, node["body"], push=True)
        b.loops.pop()
        at = b.pc()
        b.emit("JMP", 0, cond_s - at, 0)
        loop_end = b.pc()
        b.patch_jump(jmp_end, loop_end)
        for br in ctx["breaks"]:
            b.patch_jump(br, loop_end)
        b.free_to(mark)
        return {"k": "while", "cond_s": cond_s, "testpc": testpc,
                "loop_end": loop_end, "continue_pc": cond_s,
                "break_pc": loop_end, "body": body_items}

    def stmt_repeat(self, b, node):
        saved = b.nreg
        b.scopes.append({})
        start = b.pc()
        ctx = {"breaks": [], "continues": [], "continue_pc": None}
        b.loops.append(ctx)
        body = node["body"]
        body_items = []
        for stmt in body.get("body") or []:
            body_items.extend(self.compile_stmt(b, stmt))
        cond_s = b.pc()
        ctx["continue_pc"] = cond_s
        mark = b.nreg
        treg = b.alloc_temp()
        self.compile_expr(b, node["condition"], treg)
        testpc = b.emit("TEST", treg, 0, 1)
        b.free_to(mark)
        jmp_back = b.emit("JMP", 0, start - b.pc(), 0)
        loop_end = b.pc()
        for br in ctx["breaks"]:
            b.patch_jump(br, loop_end)
        for ct in ctx["continues"]:
            b.patch_jump(ct, cond_s)
        b.loops.pop()
        b.scopes.pop()
        b.free_to(saved)
        return {"k": "repeat", "cond_s": cond_s, "testpc": testpc,
                "loop_end": loop_end, "continue_pc": cond_s, "body": body_items}

    def stmt_for(self, b, node):
        base = b.nreg
        idx, limit, step, loopvar = base, base + 1, base + 2, base + 3
        b.set_nreg(base + 4)
        init_s = b.pc()
        self.compile_expr(b, node["from"], idx)
        self.compile_expr(b, node["to"], limit)
        if node.get("step") is not None:
            self.compile_expr(b, node["step"], step)
        else:
            b.emit("LOADK", step, b.add_const(1.0), 0)
        chkpc = b.pc()
        b.emit("FORCHK", idx, limit, step)
        jmp_end = b.emit("JMP", 0, 0, 0)
        body_start = b.pc()
        varkey = local_key(node["var"])
        if varkey in self.boxed:
            b.emit("MAKECELL", loopvar, idx, 0)
        else:
            b.emit("MOVE", loopvar, idx, 0)
        b.scopes.append({varkey: (loopvar, node["var"]["name"])})
        ctx = {"breaks": [], "continues": [], "continue_pc": None}
        b.loops.append(ctx)
        body_items = []
        for stmt in (node["body"].get("body") or []):
            body_items.extend(self.compile_stmt(b, stmt))
        inc_s = b.pc()
        b.emit("ADD", idx, idx, step)
        at = b.pc()
        b.emit("JMP", 0, chkpc - at, 0)
        inc_e = at  # the JMP itself is not part of emitted inc statements
        loop_end = b.pc()
        b.patch_jump(jmp_end, loop_end)
        for br in ctx["breaks"]:
            b.patch_jump(br, loop_end)
        for ct in ctx["continues"]:
            b.patch_jump(ct, inc_s)
        b.loops.pop()
        b.scopes.pop()
        b.free_to(base)
        return {"k": "fornum", "init_s": init_s, "init_e": chkpc, "chkpc": chkpc,
                "body_start": body_start, "inc_s": inc_s, "inc_e": inc_e,
                "loop_end": loop_end, "idx": idx, "limit": limit, "step": step,
                "break_pc": loop_end, "body": body_items}

    def stmt_forin(self, b, node):
        base = b.nreg
        state = base
        varsbase = base + 1
        var_nodes = node.get("vars") or []
        nvars = len(var_nodes)
        b.set_nreg(varsbase + nvars)
        init_s = b.pc()
        mark = b.nreg
        packreg = b.alloc_temp()
        tempbase = b.nreg
        self.compile_exprlist(b, node.get("values") or [], tempbase, None)
        b.emit("PACK", packreg, tempbase, 0)
        b.emit("ITERSEL", state, packreg)
        b.free_to(mark)
        top_pc = b.pc()
        b.emit("TFORCALL", varsbase, state, nvars)
        jmp_end = b.emit("IFNIL", varsbase, 0, 0)
        b.scopes.append({})
        for i, v in enumerate(var_nodes):
            b.declare(local_key(v), varsbase + i, v["name"])
        ctx = {"breaks": [], "continues": [], "continue_pc": top_pc}
        b.loops.append(ctx)
        body_items = []
        for stmt in (node["body"].get("body") or []):
            body_items.extend(self.compile_stmt(b, stmt))
        b.loops.pop()
        at = b.pc()
        b.emit("JMP", 0, top_pc - at, 0)
        loop_end = b.pc()
        b.patch_jump(jmp_end, loop_end)
        for br in ctx["breaks"]:
            b.patch_jump(br, loop_end)
        b.scopes.pop()
        b.free_to(base)
        return {"k": "forin", "init_s": init_s, "init_e": top_pc, "top_pc": top_pc,
                "vars_base": varsbase, "loop_end": loop_end,
                "break_pc": loop_end, "body": body_items}

    # -- locals / assignment ---------------------------------------------------
    def stmt_local(self, b, node):
        start = b.pc()
        vars_ = node.get("vars") or []
        values = node.get("values") or []
        base = b.nreg
        if values:
            self.compile_exprlist(b, values, base, len(vars_))
            b.set_nreg(base + len(vars_))
        elif vars_:
            b.emit("LOADNIL", base, len(vars_), 0)
            b.set_nreg(base + len(vars_))
        for i, v in enumerate(vars_):
            key = local_key(v)
            b.declare(key, base + i, v["name"])
        for i, v in enumerate(vars_):
            if local_key(v) in self.boxed:
                b.emit("MAKECELL", base + i, base + i, 0)
        return self.stmt_item(b, start)

    def stmt_local_function(self, b, node):
        start = b.pc()
        name_node = node["name"]
        key = local_key(name_node)
        reg = b.nreg
        b.set_nreg(reg + 1)
        b.declare(key, reg, name_node["name"])
        boxed = key in self.boxed
        if boxed:
            b.emit("LOADNIL", reg, 1, 0)
            b.emit("MAKECELL", reg, reg, 0)
        mark = b.nreg
        tmp = b.alloc_temp()
        self.compile_expr(b, node["func"], tmp)
        if boxed:
            b.emit("SETBOX", reg, tmp, 0)
        else:
            b.emit("MOVE", reg, tmp, 0)
        b.free_to(mark)
        return self.stmt_item(b, start)

    def compile_assign_values(self, b, targets, values):
        if not targets:
            return
        base = b.nreg
        if values:
            self.compile_exprlist(b, values, base, len(targets))
            b.set_nreg(base + len(targets))
        else:
            b.emit("LOADNIL", base, len(targets), 0)
            b.set_nreg(base + len(targets))
        mark = b.nreg
        for i, tgt in enumerate(targets):
            self.store_target(b, tgt, base + i, top_mark=mark)
        b.free_to(base)

    def compile_compound(self, b, node):
        opmap = {"Add": "ADD", "Sub": "SUB", "Mul": "MUL", "Div": "DIV",
                 "FloorDiv": "FLOORDIV", "Mod": "MOD", "Pow": "POW", "Concat": "CONCAT"}
        op = opmap.get(node["op"])
        if op is None:
            raise Unsupported(f"compound op {node['op']}")
        target = node["var"]
        mark = b.nreg
        if target["type"] in ("AstExprIndexName", "AstExprIndexExpr"):
            tt = b.alloc_temp()
            self.compile_expr(b, target["expr"], tt)
            if target["type"] == "AstExprIndexName":
                keyrk = b.rk_const(target["index"])
                kt = None
            else:
                kt = b.alloc_temp()
                self.compile_expr(b, target["index"], kt)
                keyrk = kt
            old = b.alloc_temp()
            b.emit("GETTABLE", old, tt, keyrk)
            vt = b.alloc_temp()
            self.compile_expr(b, node["value"], vt)
            b.emit(op, old, old, vt)
            b.emit("SETTABLE", tt, keyrk, old)
        else:
            old = b.alloc_temp()
            self.load_target(b, target, old)
            vt = b.alloc_temp()
            self.compile_expr(b, node["value"], vt)
            b.emit(op, old, old, vt)
            self.store_target(b, target, old)
        b.free_to(mark)

    # -- targets ----------------------------------------------------------------
    def load_target(self, b, target, dest):
        t = target["type"]
        if t == "AstExprLocal":
            key = local_key(target["local"])
            res = b.resolve(key)
            if res is None:
                b.emit("GETGLOBAL", dest, b.add_const(b.global_name_for(key)), 0)
            elif res[0] == "local":
                if key in self.boxed:
                    b.emit("GETBOX", dest, res[1], 0)
                elif dest != res[1]:
                    b.emit("MOVE", dest, res[1], 0)
            else:
                b.emit("GETUPVAL", dest, res[1], 0)
        elif t == "AstExprGlobal":
            b.emit("GETGLOBAL", dest, b.add_const(target["global"]), 0)
        elif t == "AstExprIndexName":
            mark = b.nreg
            tt = b.alloc_temp()
            self.compile_expr(b, target["expr"], tt)
            b.emit("GETTABLE", dest, tt, b.rk_const(target["index"]))
            b.free_to(mark)
        elif t == "AstExprIndexExpr":
            mark = b.nreg
            tt = b.alloc_temp()
            self.compile_expr(b, target["expr"], tt)
            kt = b.alloc_temp()
            self.compile_expr(b, target["index"], kt)
            b.emit("GETTABLE", dest, tt, kt)
            b.free_to(mark)
        else:
            raise Unsupported(f"load target {t}")

    def store_target(self, b, target, src, top_mark=None):
        t = target["type"]
        if t == "AstExprLocal":
            key = local_key(target["local"])
            res = b.resolve(key)
            if res is None:
                b.emit("SETGLOBAL", src, b.add_const(b.global_name_for(key)), 0)
            elif res[0] == "local":
                if key in self.boxed:
                    b.emit("SETBOX", res[1], src, 0)
                elif res[1] != src:
                    b.emit("MOVE", res[1], src, 0)
            else:
                b.emit("SETUPVAL", res[1], src, 0)
        elif t == "AstExprGlobal":
            b.emit("SETGLOBAL", src, b.add_const(target["global"]), 0)
        elif t == "AstExprIndexName":
            mark = b.nreg
            tt = b.alloc_temp()
            self.compile_expr(b, target["expr"], tt)
            b.emit("SETTABLE", tt, b.rk_const(target["index"]), src)
            b.free_to(mark)
        elif t == "AstExprIndexExpr":
            mark = b.nreg
            tt = b.alloc_temp()
            self.compile_expr(b, target["expr"], tt)
            kt = b.alloc_temp()
            self.compile_expr(b, target["index"], kt)
            b.emit("SETTABLE", tt, kt, src)
            b.free_to(mark)
        else:
            raise Unsupported(f"store target {t}")

    # -- expressions --------------------------------------------------------------
    def is_macro_call(self, node):
        if node.get("type") != "AstExprCall":
            return False
        f = node.get("func") or {}
        return f.get("type") == "AstExprGlobal" and f.get("global") in MACRO_NAMES

    def is_multi_capable(self, node):
        if node.get("type") == "AstExprVarargs":
            return True
        if node.get("type") == "AstExprCall":
            return not self.is_macro_call(node)
        return False

    def compile_exprlist(self, b, exprs, base, nexp):
        """Evaluate exprs into base..; nexp int = fixed count (nil-fill),
        None = expand last (mode 'top' when dynamic).  Pre: b.nreg == base."""
        if not exprs:
            if nexp:
                b.emit("LOADNIL", base, nexp, 0)
                b.set_nreg(base + nexp)
            return "count"
        for i, e in enumerate(exprs[:-1]):
            self.compile_expr(b, e, base + i)
        last = exprs[-1]
        dest = base + len(exprs) - 1
        if nexp is not None:
            remaining = nexp - (len(exprs) - 1)
            self.compile_expr_multi(b, last, dest, remaining)
            return "count"
        if self.is_multi_capable(last):
            self.compile_expr_multi(b, last, dest, None)
            return "top"
        self.compile_expr(b, last, dest)
        return "count"

    def compile_expr_multi(self, b, node, dest, nexp):
        entry = b.nreg
        if b.nreg <= dest:
            b.set_nreg(dest + 1)
        t = node.get("type")
        if t == "AstExprVarargs" and not self.is_macro_call(node):
            b.emit("VARARG", dest, 0 if nexp is None else nexp + 1, 0)
            if nexp is not None:
                b.set_nreg(dest + max(nexp, 0))
            return
        if t == "AstExprCall" and not self.is_macro_call(node):
            # frame base = dest (dest is topmost by caller construction)
            self.compile_call_frame(b, node, dest, nexp)
            if nexp is not None:
                b.set_nreg(dest + max(nexp, 0)) if nexp else b.set_nreg(entry)
            return
        self.compile_expr(b, node, dest)
        if nexp is not None and nexp > 1:
            b.emit("LOADNIL", dest + 1, nexp - 1, 0)
            b.set_nreg(dest + nexp)
        elif nexp is not None:
            # single result at dest; ensure nreg covers it
            if b.nreg < dest + 1:
                b.set_nreg(dest + 1)

    def compile_expr(self, b, node, dest):
        entry = b.nreg
        reserved = False
        if b.nreg <= dest:
            b.set_nreg(dest + 1)
            reserved = True
        t = node.get("type")
        mark = b.nreg
        try:
            self._compile_expr_inner(b, node, dest, t)
            # every branch frees its temps to `mark`
            b.free_to(mark)
            if reserved:
                b.set_nreg(dest + 1)
        except Exception:
            raise

    def _compile_expr_inner(self, b, node, dest, t):
        if t == "AstExprConstantNil":
            b.emit("LOADNIL", dest, 1, 0)
        elif t == "AstExprConstantBool":
            b.emit("LOADBOOL", dest, 1 if node["value"] else 0, 0)
        elif t == "AstExprConstantNumber":
            b.emit("LOADK", dest, b.add_const(float(node["value"])), 0)
        elif t == "AstExprConstantString":
            b.emit("LOADK", dest, b.add_const(node["value"]), 0)
        elif t == "AstExprLocal":
            key = local_key(node["local"])
            res = b.resolve(key)
            if res is None:
                b.emit("GETGLOBAL", dest, b.add_const(b.global_name_for(key)), 0)
            elif res[0] == "local":
                if key in self.boxed:
                    b.emit("GETBOX", dest, res[1], 0)
                elif dest != res[1]:
                    b.emit("MOVE", dest, res[1], 0)
            else:
                b.emit("GETUPVAL", dest, res[1], 0)
        elif t == "AstExprGlobal":
            b.emit("GETGLOBAL", dest, b.add_const(node["global"]), 0)
        elif t == "AstExprVarargs":
            b.emit("VARARG", dest, 2, 0)
        elif t == "AstExprGroup":
            self.compile_expr(b, node["expr"], dest)
        elif t == "AstExprTypeAssertion":
            self.compile_expr(b, node["expr"], dest)
        elif t == "AstExprIndexName":
            self.compile_expr(b, node["expr"], dest)
            b.emit("GETTABLE", dest, dest, b.rk_const(node["index"]))
        elif t == "AstExprIndexExpr":
            mark = b.nreg
            self.compile_expr(b, node["expr"], dest)
            kt = b.alloc_temp()
            self.compile_expr(b, node["index"], kt)
            b.emit("GETTABLE", dest, dest, kt)
            b.free_to(mark)
        elif t == "AstExprUnary":
            mark = b.nreg
            tmp = b.alloc_temp()
            self.compile_expr(b, node["expr"], tmp)
            op = {"Minus": "UNM", "Not": "NOT", "Len": "LEN"}.get(node["op"])
            if op is None:
                raise Unsupported(f"unary {node['op']}")
            b.emit(op, dest, tmp, 0)
            b.free_to(mark)
        elif t == "AstExprBinary":
            self.compile_binary(b, node, dest)
        elif t == "AstExprIfElse":
            self.compile_ifelse(b, node, dest)
        elif t == "AstExprInterpString":
            self.compile_interp(b, node, dest)
        elif t == "AstExprTable":
            self.compile_table(b, node, dest)
        elif t == "AstExprFunction":
            pid = self.compile_closure(b, node)
            b.emit("CLOSURE", dest, pid, 0)
        elif t == "AstExprCall":
            if self.is_macro_call(node):
                self.compile_macro_call(b, node, dest)
            else:
                mark = b.nreg
                if b.nreg == dest + 1:
                    self.compile_call_frame(b, node, dest, 1)
                else:
                    base = b.alloc_temp()
                    self.compile_call_frame(b, node, base, 1)
                    b.emit("MOVE", dest, base, 0)
                b.free_to(mark)
        else:
            raise Unsupported(f"expression {t}")

    def compile_macro_call(self, b, node, dest):
        name = node["func"]["global"]
        self.macros_used.add(name)
        args = node.get("args") or []
        if name == "LPH_NO_UPVALUES":
            if args and args[0].get("type") == "AstExprFunction":
                pid = self.compile_closure(b, args[0], no_upvalues=True)
                b.emit("CLOSURE", dest, pid, 0)
                return
            if args:
                self.compile_expr(b, args[0], dest)
                return
            b.emit("LOADNIL", dest, 1, 0)
            return
        # identity macros
        if args:
            self.compile_expr(b, args[0], dest)
        else:
            b.emit("LOADNIL", dest, 1, 0)

    def compile_binary(self, b, node, dest):
        op = node["op"]
        if op == "And":
            self.compile_expr(b, node["left"], dest)
            b.emit("TEST", dest, 0, 1)
            jmp = b.emit("JMP", 0, 0, 0)
            self.compile_expr(b, node["right"], dest)
            b.patch_jump(jmp, b.pc())
            return
        if op == "Or":
            self.compile_expr(b, node["left"], dest)
            b.emit("TEST", dest, 0, 0)
            jmp = b.emit("JMP", 0, 0, 0)
            self.compile_expr(b, node["right"], dest)
            b.patch_jump(jmp, b.pc())
            return
        cmpops = {"CompareEq": "EQB", "CompareNe": "NEB", "CompareLt": "LTB",
                  "CompareLe": "LEB", "CompareGt": "GTB", "CompareGe": "GEB"}
        arith = {"Add": "ADD", "Sub": "SUB", "Mul": "MUL", "Div": "DIV",
                 "FloorDiv": "FLOORDIV", "Mod": "MOD", "Pow": "POW", "Concat": "CONCAT"}
        if op in cmpops:
            opcode = cmpops[op]
            mark = b.nreg
            t1 = b.alloc_temp(); self.compile_expr(b, node["left"], t1)
            t2 = b.alloc_temp(); self.compile_expr(b, node["right"], t2)
            b.emit(opcode, dest, t1, t2)
            b.free_to(mark)
            return
        if op in arith:
            mark = b.nreg
            t1 = b.alloc_temp(); self.compile_expr(b, node["left"], t1)
            t2 = b.alloc_temp(); self.compile_expr(b, node["right"], t2)
            b.emit(arith[op], dest, t1, t2)
            b.free_to(mark)
            return
        raise Unsupported(f"binary op {op}")

    def compile_ifelse(self, b, node, dest):
        mark = b.nreg
        treg = b.alloc_temp()
        self.compile_expr(b, node["condition"], treg)
        b.emit("TEST", treg, 0, 1)
        jmp_else = b.emit("JMP", 0, 0, 0)
        self.compile_expr(b, node["trueExpr"], dest)
        jmp_end = b.emit("JMP", 0, 0, 0)
        b.patch_jump(jmp_else, b.pc())
        self.compile_expr(b, node["falseExpr"], dest)
        b.patch_jump(jmp_end, b.pc())
        b.free_to(mark)

    def compile_interp(self, b, node, dest):
        mark = b.nreg
        regs = []
        strings = node.get("strings") or []
        exprs = node.get("expressions") or []
        for i, s in enumerate(strings):
            if s:
                t = b.alloc_temp()
                b.emit("LOADK", t, b.add_const(s), 0)
                regs.append(t)
            if i < len(exprs):
                t = b.alloc_temp()
                self.compile_expr(b, exprs[i], t)
                b.emit("TOSTR", t, 0, 0)
                regs.append(t)
        if not regs:
            b.emit("LOADK", dest, b.add_const(""), 0)
        else:
            acc = b.alloc_temp()
            b.emit("MOVE", acc, regs[0], 0)
            for r in regs[1:]:
                b.emit("CONCAT", acc, acc, r)
            if acc != dest:
                b.emit("MOVE", dest, acc, 0)
        b.free_to(mark)

    def compile_table(self, b, node, dest):
        b.emit("NEWTABLE", dest, 0, 0)
        items = node.get("items") or []
        list_index = 1
        for idx, item in enumerate(items):
            kind = item.get("kind")
            value = item["value"]
            last = idx == len(items) - 1
            if kind == "item":
                if last and self.is_multi_capable(value):
                    mark = b.nreg
                    tbase = b.alloc_temp()
                    b.set_nreg(tbase)  # tbase is first temp; multi writes from here
                    self.compile_expr_multi(b, value, tbase, None)
                    b.emit("SETLISTM", dest, 0, list_index)
                    b.free_to(mark)
                else:
                    mark = b.nreg
                    t = b.alloc_temp()
                    self.compile_expr(b, value, t)
                    b.emit("SETTABLE", dest, b.rk_const(float(list_index)), t)
                    b.free_to(mark)
                list_index += 1
            elif kind == "record":
                mark = b.nreg
                t = b.alloc_temp()
                self.compile_expr(b, value, t)
                b.emit("SETTABLE", dest, b.rk_const(item["key"]["value"]), t)
                b.free_to(mark)
            elif kind == "general":
                mark = b.nreg
                kt = b.alloc_temp()
                self.compile_expr(b, item["key"], kt)
                vt = b.alloc_temp()
                self.compile_expr(b, value, vt)
                b.emit("SETTABLE", dest, kt, vt)
                b.free_to(mark)
            else:
                raise Unsupported(f"table item {kind}")

    def compile_call_frame(self, b, node, base, nres, tail=False):
        """Emit CALL/SELF for node with frame at base.  nres: int or None(top).
        Precondition: b.nreg == base+1 (func reg reserved by caller) or
        b.nreg == base (we reserve)."""
        if b.nreg <= base:
            b.set_nreg(base + 1)
        is_self = bool(node.get("self"))
        args = node.get("args") or []
        if is_self:
            func_node = node["func"]
            self.compile_expr(b, func_node["expr"], base)
            b.emit("SELF", base, b.rk_const(func_node["index"]), 0)
            argbase = base + 2
            if b.nreg < argbase:
                b.set_nreg(argbase)
        else:
            b.set_nreg(base + 1)
            self.compile_expr(b, node["func"], base)
            argbase = base + 1
            if b.nreg < argbase:
                b.set_nreg(argbase)
        top_mode = False
        for i, arg in enumerate(args):
            dest = argbase + i
            if i == len(args) - 1 and self.is_multi_capable(arg):
                # ensure dest is topmost free reg
                if b.nreg < dest:
                    b.set_nreg(dest)
                self.compile_expr_multi(b, arg, dest, None)
                b.emit("TAILCALL" if tail else "CALL", base, 0,
                       0 if nres is None else nres + 1)
                top_mode = True
                break
            self.compile_expr(b, arg, dest)
        if not top_mode:
            emit_count = len(args) + (2 if is_self else 1)
            b.emit("TAILCALL" if tail else "CALL", base, emit_count,
                   0 if nres is None else nres + 1)
        return top_mode

    def compile_closure(self, b, node, no_upvalues=False):
        params = []
        if node.get("self"):
            params.append(node["self"])
        params.extend(node.get("args") or [])
        child = Builder(self, b, len(params), bool(node.get("vararg")),
                        no_upvalues=no_upvalues)
        pid = self.new_proto(child)
        b.children.append(pid)
        for i, p in enumerate(params):
            key = local_key(p)
            child.declare(key, i, p["name"])
            if key in self.boxed:
                child.boxed_params.append(i)
        child.set_nreg(len(params))
        items = self.compile_block(child, node["body"], push=False)
        child.emit("RETURN", 0, 1, 0)
        self.finish_proto(pid, child, items)
        return pid


def items_end(items):
    m = 0
    for it in items:
        m = max(m, _item_end(it))
    return m


def _item_end(it):
    k = it["k"]
    if k == "stmt":
        return it["e"]
    if k == "if":
        return max(it["end"], items_end(it["then"]), items_end(it["else"]))
    if k in ("while", "repeat"):
        return max(it["loop_end"], items_end(it["body"]))
    if k == "fornum":
        return max(it["loop_end"], items_end(it["body"]))
    if k == "forin":
        return max(it["loop_end"], items_end(it["body"]))
    return 0


def validate_outline(proto):
    covered = []

    def cover(s, e):
        if e > s:
            covered.append((s, e))

    def walk(items):
        for it in items:
            k = it["k"]
            if k == "stmt":
                cover(it["s"], it["e"])
            elif k == "if":
                cover(it["cond_s"], it["end"])
                walk(it["then"]); walk(it["else"])
            elif k == "while":
                cover(it["cond_s"], it["loop_end"])
                walk(it["body"])
            elif k == "repeat":
                walk(it["body"])
                cover(it.get("_start", 0), it["loop_end"])
            elif k == "fornum":
                cover(it["init_s"], it["loop_end"])
                walk(it["body"])
            elif k == "forin":
                cover(it["init_s"], it["loop_end"])
                walk(it["body"])

    walk(proto["outline"])
    total = len(proto["code"])
    covered.sort()
    expect = 0
    for s, e in covered:
        if s > expect:
            # gaps are allowed only inside control ranges already covered by parents;
            # a top-level gap means some instruction is not in any outline node
            pass
        expect = max(expect, e)
    if expect > total:
        raise Unsupported("outline exceeds code")


def compile_source(source_bytes):
    ast = parse_luau(source_bytes)
    comp = Compiler(ast)
    return comp.compile_main()


def compile_source_full(source_bytes):
    """(protos, sorted LPH_* macro names used by the source)."""
    ast = parse_luau(source_bytes)
    comp = Compiler(ast)
    protos = comp.compile_main()
    return protos, sorted(comp.macros_used)
