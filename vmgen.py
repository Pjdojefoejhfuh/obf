"""Generate the Luraph-15.2-shaped VM file for compiled protos.

The generated Lua is a real register-VM interpreter: a single inline
`return setmetatable({...},{}):Entry()(...)` table with permuted numeric
builtin slots, a permuted opcode->dispatch-state table, one handler
function per opcode called from a flattened binary dispatch chain in the
run loop, per-proto encrypted blobs (lazy per-constant decryption), a
loadstring'd sub-chunk of helper handlers, Path2D-derived master key
material, and an interlocking anti-tamper probe suite.  Everything
(random slots/names/opcode permutation/crypto variant/chunk layout/
profile) is randomized per build seed.
"""
import random
import re
import struct

import brand
import vmformat
from vmformat import OPS, OP_INDEX

KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function",
    "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return",
    "then", "true", "until", "while", "continue",
}
RESERVED_FIELDS = {"I", "Is", "ps", "ys", "__LPH__"}

BUILTINS = [
    ("string_byte", "string.byte"),
    ("string_char", "string.char"),
    ("string_sub", "string.sub"),
    ("string_rep", "string.rep"),
    ("table_concat", "table.concat"),
    ("table_pack", "table.pack"),
    ("table_insert", "table.insert"),
    ("table_create", "table.create"),
    ("math_floor", "math.floor"),
    ("string_unpack", "string.unpack"),
    ("string_find", "string.find"),
    ("string_format", "string.format"),
    ("string_gmatch", "string.gmatch"),
    ("string_gsub", "string.gsub"),
    ("string_match", "string.match"),
    ("string_len", "string.len"),
    ("string_pack", "string.pack"),
    ("buffer_create", "buffer.create"),
    ("buffer_readstring", "buffer.readstring"),
    ("buffer_readu8", "buffer.readu8"),
    ("buffer_writeu8", "buffer.writeu8"),
    ("buffer_readu32", "buffer.readu32"),
    ("buffer_writeu32", "buffer.writeu32"),
    ("buffer_readu16", "buffer.readu16"),
    ("buffer_writeu16", "buffer.writeu16"),
    ("buffer_readi8", "buffer.readi8"),
    ("buffer_writei8", "buffer.writei8"),
    ("buffer_readi16", "buffer.readi16"),
    ("buffer_writei16", "buffer.writei16"),
    ("buffer_readi32", "buffer.readi32"),
    ("buffer_writei32", "buffer.writei32"),
    ("buffer_readf32", "buffer.readf32"),
    ("buffer_writef32", "buffer.writef32"),
    ("buffer_readf64", "buffer.readf64"),
    ("buffer_writef64", "buffer.writef64"),
    ("buffer_readbits", "buffer.readbits"),
    ("buffer_writebits", "buffer.writebits"),
    ("buffer_fill", "buffer.fill"),
    ("buffer_writestring", "buffer.writestring"),
    ("buffer_tostring", "buffer.tostring"),
    ("buffer_len", "buffer.len"),
    ("bit32_bxor", "bit32.bxor"),
    ("bit32_bor", "bit32.bor"),
    ("bit32_band", "bit32.band"),
    ("bit32_bnot", "bit32.bnot"),
    ("bit32_lshift", "bit32.lshift"),
    ("bit32_rshift", "bit32.rshift"),
    ("bit32_arshift", "bit32.arshift"),
    ("bit32_rrotate", "bit32.rrotate"),
    ("bit32_lrotate", "bit32.lrotate"),
    ("bit32_extract", "bit32.extract"),
    ("bit32_replace", "bit32.replace"),
    ("bit32_countlz", "bit32.countlz"),
    ("bit32_countrz", "bit32.countrz"),
    ("vector_create", "vector.create"),
    ("vector2_new", "(Vector2 and Vector2.new)"),
    ("vector3_new", "(Vector3 and Vector3.new)"),
    ("udim2_new", "(UDim2 and UDim2.new)"),
    ("udim_new", "(UDim and UDim.new)"),
    ("rect_new", "(Rect and Rect.new)"),
    ("cframe_new", "(CFrame and CFrame.new)"),
    ("color3_new", "(Color3 and Color3.new)"),
    ("table_clear", "table.clear"),
    ("table_find", "table.find"),
    ("table_freeze", "table.freeze"),
    ("math_abs", "math.abs"),
    ("math_ceil", "math.ceil"),
    ("math_max", "math.max"),
    ("math_min", "math.min"),
    ("math_random", "math.random"),
    ("typeof", "typeof"),
    ("tostring", "tostring"),
    ("select", "select"),
    ("task_lib", "task"),
    ("instance_lib", "Instance"),
    ("instance_new", "(Instance and Instance.new)"),
    ("p2dcp_lib", "Path2DControlPoint"),
    ("debug_lib", "debug"),
    ("debug_info", "(debug and debug.info)"),
    ("islclosure", "islclosure"),
    ("getfenv", "getfenv"),
    ("setfenv", "setfenv"),
    ("loadstring", "loadstring"),
    ("game", "game"),
]

HELPER_NAMES = ["const", "dec", "mix", "mul", "getproto", "parse", "closure",
                "run", "pack", "iter", "derive", "phash", "soft", "rob",
                "probe", "step", "decenc", "noop"] + [f"probe{i}" for i in range(1, 12)]


class NameGen:
    def __init__(self, rng):
        self.rng = rng
        self.used = set(RESERVED_FIELDS)

    def name(self, n=None):
        while True:
            if n:
                ln = n
            else:
                r = self.rng.random()
                ln = 1 if r < 0.36 else (2 if r < 0.96 else 3)
            s = self.rng.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
            s += "".join(self.rng.choice(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
                for _ in range(ln - 1))
            if s not in KEYWORDS and s not in self.used:
                self.used.add(s)
                return s


def lua_num(v):
    if isinstance(v, float):
        if v == int(v) and abs(v) < 1e15:
            return str(int(v))
        return repr(v)
    return str(v)


METHOD_CODES = {
    "GetLength": 0, "GetPositionOnCurve": 1, "GetTangentOnCurve": 2,
    "GetPositionOnCurveArcLength": 3, "GetTangentOnCurveArcLength": 4,
}
METHOD_NAMES = ["GetLength", "GetPositionOnCurve", "GetTangentOnCurve",
                "GetPositionOnCurveArcLength", "GetTangentOnCurveArcLength"]


def lua_profile(profile):
    def nums(values):
        return "{" + ",".join(lua_num(v) for v in values) + "}"
    segments = ",".join(
        "{" + ",".join(nums(pt) for pt in seg) + "}"
        for seg in profile["controlPoints"])

    def query_lua(q):
        code = METHOD_CODES.get(q["method"])
        m = f"method={code}" if code is not None else 'method="%s"' % q["method"]
        return "{%s%s}" % (m, ',t=%s' % lua_num(q["t"]) if "t" in q else "")

    queries = ",".join(query_lua(q) for q in profile["queries"])
    methods = ",".join(
        '"%s".." %s"' % (name[:len(name) // 2], name[len(name) // 2:]) for name in METHOD_NAMES)
    return ("{sample=%d,position=%s,size=%s,controlPoints={%s},queries={%s},methods={%s},"
            "taskDelay=%d,folderName=\"%s\",digest=\"%s\",qpos=%d,qtan=%d}"
            % (profile["sample"], nums(profile["position"]), nums(profile["size"]),
               segments, queries, methods, profile["taskDelay"], profile["folderName"],
               profile["digest"], profile["qpos"], profile["qtan"]))


def num_expr(rng, value):
    """Random arithmetic spelling of a non-negative int (decoder-evaluable)."""
    r = rng.random()
    if r < 0.45 or value < 2:
        return str(value)
    if r < 0.7:
        a = rng.randint(1, value - 1)
        return f"({a}+{value - a})"
    if r < 0.9:
        d = rng.randint(1, 99999)
        return f"({value + d}-{d})"
    # factor form when possible, else add form
    for a in range(2, 40):
        if value % a == 0 and value // a > 1:
            return f"({a}*{value // a})"
    a = rng.randint(1, value - 1)
    return f"({a}+{value - a})"


def encode_alphabet(data, alphabet):
    rev_len = len(alphabet)
    out = []
    for byte in data:
        out.append(alphabet[byte // rev_len])
        out.append(alphabet[byte % rev_len])
    return "".join(out)


# ---------------------------------------------------------------------------
# Lua handler templates.  Tokens: @S:name@ slot ref (T[n]), @H:name@ handler
# field name, @F:name@ table field name.
# ---------------------------------------------------------------------------

def rk_pair():
    return ("local _x,_y;if %B%>=0 then _x=%R%[%B%+1] else _x=T:@H:const@(%P%,-%B%-1) end;"
            "if %C%>=0 then _y=%R%[%C%+1] else _y=T:@H:const@(%P%,-%C%-1) end;")


def rk_one(var, dst="_x"):
    return (f"local {dst};if {var}>=0 then {dst}=%R%[{var}+1] "
            f"else {dst}=T:@H:const@(%P%,-{var}-1) end;")


def dispatch_handlers():
    h = {}
    h["LOADK"] = "%R%[%A%+1]=T:@H:const@(%P%,%B%);return %PCFALL%"
    h["LOADBOOL"] = "%R%[%A%+1]=%B%~=0;return -1-%C%,nil,nil,%A%,%B%"
    h["LOADNIL"] = "for _i=0,%B%-1 do %R%[%A%+1+_i]=nil end;return %PCFALL%"
    h["MOVE"] = "%R%[%A%+1]=%R%[%B%+1];return %PCFALL%"
    h["GETUPVAL"] = "%R%[%A%+1]=%U%[%B%+1].v;return %PCFALL%"
    h["SETUPVAL"] = "%U%[%A%+1].v=%R%[%B%+1];return %PCFALL%"
    h["GETBOX"] = "%R%[%A%+1]=%R%[%B%+1].v;return %PCFALL%"
    h["SETBOX"] = "%R%[%A%+1].v=%R%[%B%+1];return %PCFALL%"
    h["MAKECELL"] = "%R%[%A%+1]={v=%R%[%B%+1]};return %PCFALL%"
    h["GETGLOBAL"] = "%R%[%A%+1]=T.@F:env@[T:@H:const@(%P%,%B%)];return %PCFALL%"
    h["SETGLOBAL"] = "T.@F:env@[T:@H:const@(%P%,%B%)]=%R%[%A%+1];return %PCFALL%"
    h["GETTABLE"] = rk_one("%C%") + "%R%[%A%+1]=%R%[%B%+1][_x];return %PCFALL%"
    h["SETTABLE"] = rk_one("%B%") + "%R%[%A%+1][_x]=%R%[%C%+1];return %PCFALL%"
    h["NEWTABLE"] = "%R%[%A%+1]={};return %PCFALL%"
    h["SELF"] = ("local _o=%R%[%A%+1];%R%[%A%+1]=_o[T:@H:const@(%P%,-%B%-1)];"
                 "%R%[%A%+2]=_o;return %PCFALL%")
    for op, oper in [("ADD", "+"), ("SUB", "-"), ("MUL", "*"), ("DIV", "/"),
                     ("FLOORDIV", "//"), ("MOD", "%"), ("POW", "^")]:
        h[op] = rk_pair() + f"%R%[%A%+1]=_x{oper}_y;return %PCFALL%"
    h["UNM"] = "%R%[%A%+1]=-%R%[%B%+1];return %PCFALL%"
    h["NOT"] = "%R%[%A%+1]=not %R%[%B%+1];return %PCFALL%"
    h["LEN"] = "%R%[%A%+1]=#%R%[%B%+1];return %PCFALL%"
    h["CONCAT"] = rk_pair() + "%R%[%A%+1]=_x.._y;return %PCFALL%"
    h["JMP"] = "return %PC%+%B%,nil,nil,%A%,%C%"
    h["TEST"] = ("local _t=%R%[%A%+1]~=nil and %R%[%A%+1]~=false;"
                 "if _t==(%C%~=0) then return -2 end;return %PCFALL%")
    h["CALL"] = (
        "local _f=%R%[%A%+1];local _n=%B%==0 and (%TOP%-%A%-1) or (%B%-1);"
        "local _args={};for _i=1,_n do _args[_i]=%R%[%A%+1+_i] end;"
        "local _res=T:@H:pack@(_f(unpack(_args,1,_n)));"
        "local _cnt=%C%==0 and _res.n or (%C%-1);"
        "for _i=1,_cnt do %R%[%A%+_i]=_res[_i] end;"
        "T:@H:step@();"
        "return %PCFALL%,nil,(%C%==0 and (%A%+_res.n) or %TOP%)")
    h["RETURN"] = (
        "local _n=%B%==0 and (%TOP%-%A%) or (%B%-1);local _r={n=_n};"
        "for _i=1,_n do _r[_i]=%R%[%A%+_i] end;return %PC%,_r,%TOP%")
    h["TAILCALL"] = (
        "local _f=%R%[%A%+1];local _n=%B%==0 and (%TOP%-%A%-1) or (%B%-1);"
        "local _args={n=_n};for _i=1,_n do _args[_i]=%R%[%A%+1+_i] end;"
        "if T.@F:tags@[_f] then return %PC%,{_tail=true,f=_f,args=_args},%TOP% end;"
        "return %PC%,T:@H:pack@(_f(unpack(_args,1,_n))),%TOP%")
    h["CLOSURE"] = "%R%[%A%+1]=T:@H:closure@(%B%,%R%,%U%);return %PCFALL%"
    h["VARARG"] = (
        "local _n=%B%==0 and %V%.n or (%B%-1);for _i=1,_n do %R%[%A%+_i]=%V%[_i] end;"
        "if %B%>0 then for _i=_n+1,%B%-1 do %R%[%A%+_i]=nil end;return %PCFALL% end;"
        "return %PCFALL%,nil,%A%+%V%.n")
    h["SETLISTM"] = (
        "local _t=%R%[%A%+1];local _n=%B%==0 and (%TOP%-(%A%+1)) or %B%;"
        "for _i=0,_n-1 do _t[%C%+_i]=%R%[%A%+2+_i] end;return %PCFALL%")
    h["PACK"] = (
        "local _n=%C%==0 and (%TOP%-%B%) or %C%;local _p={n=_n};"
        "for _i=1,_n do _p[_i]=%R%[%B%+_i] end;%R%[%A%+1]=_p;return %PCFALL%")
    h["ITERSEL"] = "%R%[%A%+1]=T:@H:iter@(%R%[%B%+1]);return %PCFALL%"
    h["TFORCALL"] = (
        "local _s=%R%[%B%+1];local _x=_s.x;"
        "local _res=T:@H:pack@(_s.f(_s.s,_s.c,unpack(_x,1,#_x)));"
        "_s.c=_res[1];for _i=1,%C% do %R%[%A%+_i]=_res[_i] end;return %PCFALL%")
    h["FORCHK"] = (
        "if (%R%[%C%+1]>0 and %R%[%A%+1]>%R%[%B%+1]) or (%R%[%C%+1]<=0 and %R%[%A%+1]<%R%[%B%+1]) "
        "then return %PCFALL% end;return -2")
    h["IFNIL"] = "if %R%[%A%+1]==nil then return %PC%+%B%,nil,nil,%A%,%C% end;return %PCFALL%"
    h["TOSTR"] = "%R%[%A%+1]=@S:tostring@(%R%[%A%+1]);return %PCFALL%"
    for op, oper in [("EQB", "=="), ("NEB", "~="), ("LTB", "<"),
                     ("LEB", "<="), ("GTB", ">"), ("GEB", ">=")]:
        h[op] = rk_pair() + f"%R%[%A%+1]=_x{oper}_y;return %PCFALL%"
    return h


def decryptor_body(variant, byte_tok="@S:string_byte@", char_tok="@S:string_char@",
                   concat_tok="@S:table_concat@", bxor_tok="@S:bit32_bxor@",
                   lshift_tok="@S:bit32_lshift@", rshift_tok="@S:bit32_rshift@",
                   mul_tok=None, seed_var="_seed", str_var="_s"):
    """Lua body (as statements in a function(_s,_seed)) for keystream variant.
    When mul_tok is given it is a field-call prefix like T:@H:mul@."""
    if variant == 0:
        step = ("_st=(_st*48271+289613977)%2147483647;"
                f"_o[_i]={char_tok}({bxor_tok}({byte_tok}({str_var},_i),_st%256))")
        init = f"local _st={seed_var}%2147483647;if _st<=0 then _st=_st+2147483647 end;if _st==0 then _st=1 end;"
    elif variant == 1:
        step = ("_st=(" + bxor_tok + "(_st," + lshift_tok + "(_st,13)))%4294967296;"
                "_st=(" + bxor_tok + "(_st," + rshift_tok + "(_st,17)))%4294967296;"
                "_st=(" + bxor_tok + "(_st," + lshift_tok + "(_st,5)))%4294967296;"
                f"_o[_i]={char_tok}({bxor_tok}({byte_tok}({str_var},_i),math.floor(_st/16777216)%256))")
        init = f"local _st={seed_var}%4294967296;if _st==0 then _st=1 end;"
    else:
        # product < 2^53, exact in float64: inline arithmetic, no mul helper
        step = ("_st=(_st*1664525+1013904223)%4294967296;"
                f"_o[_i]={char_tok}({bxor_tok}({byte_tok}({str_var},_i),math.floor(_st/65536)%256))")
        init = f"local _st={seed_var}%4294967296;if _st==0 then _st=1 end;"
    return (init + "local _o={};for _i=1,#" + str_var + " do " + step +
            " end;return " + concat_tok + "(_o)")


def helper_bodies(variant, antitamper):
    """Non-dispatch helper handler bodies keyed by helper name.
    Signatures are fixed per helper (see vmgen assembly)."""
    h = {}
    h["pack"] = "function(T,...)local _t={...};_t.n=@S:select@(\"#\",...);return _t end"
    h["mul"] = ("function(T,a,b)a=a%4294967296;b=b%4294967296;"
                "local al=a%65536;local ah=(a-al)/65536;"
                "local bl=b%65536;local bh=(b-bl)/65536;"
                "return (al*bl+((al*bh+ah*bl)%65536)*65536)%4294967296 end")
    h["mix"] = ("function(T,x)x=x%4294967296;"
                "x=T:@H:mul@(@S:bit32_bxor@(x,@S:bit32_rshift@(x,16)),0x45D9F3B);"
                "x=T:@H:mul@(@S:bit32_bxor@(x,@S:bit32_rshift@(x,16)),0x45D9F3B);"
                "x=@S:bit32_bxor@(x,@S:bit32_rshift@(x,16));"
                "return x%4294967296 end")
    h["dec"] = "function(T,s,seed)" + decryptor_body(
        variant, mul_tok="T:@H:mul@", seed_var="seed", str_var="s") + " end"
    h["decenc"] = ("function(T,s)local _A=\"__ALPHABET__\";local _rev={};"
                   "for _i=1,#_A do _rev[@S:string_byte@(_A,_i)]=_i-1 end;"
                   "local _o={};local _n=1;"
                   "for _i=1,#s,2 do _o[_n]=@S:string_char@(_rev[@S:string_byte@(s,_i)]*__ALEN__+_rev[@S:string_byte@(s,_i+1)]);_n=_n+1 end;"
                   "return @S:table_concat@(_o) end")
    h["const"] = (
        "function(T,P,idx)local _i=idx+1;if P.kd[_i] then return P.kc[_i] end;"
        "local _off=P.koff[_i];local _len=P.klen[_i];"
        "local _enc=@S:string_sub@(P.kblob,_off+1,_off+_len);"
        "local _ck=T:@H:mix@(@S:bit32_bxor@(P.key,T:@H:mul@(idx+1,2654435761)));"
        "local _pl=T:@H:dec@(_enc,_ck);local _tag=@S:string_byte@(_pl,1);local _v;"
        "if _tag==1 then _v=@S:string_byte@(_pl,2)~=0 "
        "elseif _tag==2 then _v=@S:string_unpack@(\"<d\",_pl,2) "
        "elseif _tag==3 then _v=@S:string_sub@(_pl,6) end;"
        "P.kc[_i]=_v;P.kd[_i]=true;return _v end")
    h["getproto"] = (
        "function(T,pid)local _prs=T.@F:protos@;local _p=_prs[pid+1];"
        "if type(_p)==\"table\" then return _p end;"
        "local _key=T:@H:mix@(@S:bit32_bxor@(T.@F:master@,T.@F:nonces@[pid+1]));"
        "local _np=T:@H:parse@(T:@H:dec@(_p,_key),_key);"
        "_prs[pid+1]=_np;return _np end")
    h["parse"] = (
        "function(T,s,key)local _p=0;"
        "local function _u8()_p=_p+1;return @S:string_byte@(s,_p) end;"
        "local function _u16()local _a=_u8();local _b=_u8();return _a+_b*256 end;"
        "local function _u32()local _a=_u16();local _b=_u16();return _a+_b*65536 end;"
        "local function _i32()local _v=_u32();if _v>=2147483648 then _v=_v-4294967296 end;return _v end;"
        "_u8();local _np=_u16();local _va=_u8();local _nb=_u16();local _boxed={};"
        "for _i=1,_nb do _boxed[_i]=_u16() end;"
        "local _nu=_u16();local _upv={};"
        "for _i=1,_nu do local _k=_u8();local _ix=_u16();_upv[_i]={_k,_ix} end;"
        "local _nc=_u32();local _code={};"
        "for _i=1,_nc do local _ob=_u8();local _A=_u16();local _B=_i32();local _C=_i32();"
        "_code[_i]={T.@F:perm@[_ob+1],_A,_B,_C} end;"
        "local _nk=_u32();local _koff={};for _i=1,_nk do _koff[_i]=_u32() end;"
        "local _klen={};for _i=1,_nk do _klen[_i]=_u32() end;"
        "local _kblen=_u32();local _nch=_u32();local _ch={};"
        "for _i=1,_nch do _ch[_i]=_u32() end;"
        "local function _skip()local _n=_u32();for _i=1,_n do local _k=_u8();"
        "if _k==0 then _u32();_u32() elseif _k==1 then _u32();_u32();_u32();_u32();_skip();_skip() "
        "elseif _k==2 then for _j=1,5 do _u32() end;_skip() "
        "elseif _k==3 then for _j=1,4 do _u32() end;_skip() "
        "elseif _k==4 then for _j=1,11 do _u32() end;_skip() "
        "elseif _k==5 then for _j=1,6 do _u32() end;_skip() end end end;"
        "_skip();local _kblob=@S:string_sub@(s,_p+1,_p+_kblen);"
        "return {np=_np,va=_va,boxed=_boxed,upv=_upv,code=_code,kc={},kd={},"
        "koff=_koff,klen=_klen,kblob=_kblob,key=key,children=_ch} end")
    h["closure"] = (
        "function(T,pid,R,U)local _P=T:@H:getproto@(pid);local _ups={};"
        "for _i,_d in ipairs(_P.upv) do "
        "if _d[1]==0 then _ups[_i]=R[_d[2]+1] else _ups[_i]=U[_d[2]+1] end end;"
        "local _f=function(...)return T:@H:run@(_P,_ups,T:@H:pack@(...)) end;"
        "T.@F:tags@[_f]={_P,_ups};return _f end")
    h["iter"] = (
        "function(T,pack)"
        "if pack.n==1 then local _v=pack[1];local _tv=type(_v);"
        "if _tv==\"table\" or _tv==\"userdata\" then local _f,_s,_c=pairs(_v);"
        "return {f=_f,s=_s,c=_c,x={}} "
        "elseif _tv==\"function\" then return {f=_v,x={}} "
        "else error(\"attempt to iterate over a \".._tv..\" value\") end end;"
        "local _x={};for _i=4,pack.n do _x[#_x+1]=pack[_i] end;"
        "return {f=pack[1],s=pack[2],c=pack[3],x=_x} end")
    h["noop"] = "function(T,R,P,pc,A,B,C,U,V,top)return pc+1 end"
    h["derive"] = (
        "function(T)local _base=T.I[1]%4294967296;local _prof=T.@F:profile@;"
        "if _prof then local _h=T:@H:phash@(_prof);local _m=@S:bit32_bxor@(_base,_h);"
        "if _h~=T.I[2] then _m=@S:bit32_bxor@(_m,T:@H:mul@(@S:bit32_bxor@(_h,T.I[2]),2246822519)) end;"
        "local _acc=T.@F:chk@ or 0;"
        "if _acc~=0 then _m=@S:bit32_bxor@(_m,T:@H:mul@(_acc,2246822519)) end;"
        "T.@F:master@=_m%4294967296;return T.@F:master@ end;"
        "local _m=T:@H:mix@(@S:bit32_bxor@(_base,T.I[4]%4294967296));"
        "T.@F:master@=_m;return _m end")
    h["rob"] = (
        "function(T)local _ty=@S:typeof@;if _ty==nil then return false end;"
        "if @S:instance_new@==nil or @S:p2dcp_lib@==nil or @S:p2dcp_lib@.new==nil or @S:udim2_new@==nil or @S:game@==nil then return false end;"
        "local _ok,_v=pcall(_ty,@S:game@);return _ok and _v==\"Instance\" end")
    h["soft"] = (
        "function(T,prof)local _W=prof.size[2];local _H=prof.size[4];"
        "local function _res(_u)return _u[1]*_W+_u[2],_u[3]*_H+_u[4] end;"
        "local _segs={};local _cps=prof.controlPoints;"
        "for _i=1,#_cps-1 do local _a=_cps[_i];local _b=_cps[_i+1];"
        "local _ax,_ay=_res(_a[1]);local _arx,_ary=_res(_a[3]);"
        "local _blx,_bly=_res(_b[2]);local _bx,_by=_res(_b[1]);"
        "local _pts={{_ax,_ay}};"
        "if _arx~=0 or _ary~=0 then _pts[#_pts+1]={_ax+_arx,_ay+_ary} end;"
        "if _blx~=0 or _bly~=0 then _pts[#_pts+1]={_bx+_blx,_by+_bly} end;"
        "_pts[#_pts+1]={_bx,_by};local _n=#_pts;"
        "local _c={n=_n,x0=_pts[1][1],y0=_pts[1][2]};"
        "if _n==2 then _c.c1x=_pts[2][1]-_c.x0;_c.c1y=_pts[2][2]-_c.y0 "
        "elseif _n==3 then local _x1,_y1=_pts[2][1],_pts[2][2];local _x2,_y2=_pts[3][1],_pts[3][2];"
        "_c.c1x=(_x1-_c.x0)*2;_c.c1y=(_y1-_c.y0)*2;"
        "_c.c2x=(_c.x0-_x1*2)+_x2;_c.c2y=(_c.y0-_y1*2)+_y2 "
        "else local _x1,_y1=_pts[2][1],_pts[2][2];local _x2,_y2=_pts[3][1],_pts[3][2];"
        "local _x3,_y3=_pts[4][1],_pts[4][2];"
        "_c.c1x=(_x1-_c.x0)*3;_c.c1y=(_y1-_c.y0)*3;"
        "_c.c2x=((_c.x0-_x1*2)+_x2)*3;_c.c2y=((_c.y0-_y1*2)+_y2)*3;"
        "_c.c3x=((_x3-_c.x0)+_x1*3)-_x2*3;_c.c3y=((_y3-_c.y0)+_y1*3)-_y2*3 end;"
        "_segs[#_segs+1]=_c end;"
        "local _ints={};"
        "for _,_q in ipairs(prof.queries) do local _m=_q.method;"
        "if _m==1 or _m==2 then "
        "local _x=_q.t*#_segs;local _k=@S:math_floor@(_x);if _k>#_segs-1 then _k=#_segs-1 end;"
        "local _u=_x-_k;local _c=_segs[_k+1];"
        "if _m==1 then local _px,_py;"
        "if _c.n==2 then _px=_c.x0+_c.c1x*_u;_py=_c.y0+_c.c1y*_u "
        "elseif _c.n==3 then _px=_c.x0+(_c.c1x+_c.c2x*_u)*_u;_py=_c.y0+(_c.c1y+_c.c2y*_u)*_u "
        "else _px=_c.x0+(_c.c1x+(_c.c2x+_c.c3x*_u)*_u)*_u;"
        "_py=_c.y0+(_c.c1y+(_c.c2y+_c.c3y*_u)*_u)*_u end;"
        "_ints[#_ints+1]=@S:math_floor@(_px/_W*prof.qpos+0.5);"
        "_ints[#_ints+1]=@S:math_floor@(_py/_H*prof.qpos+0.5) "
        "else local _tx,_ty;"
        "if _c.n==2 then _tx=_c.c1x;_ty=_c.c1y "
        "elseif _c.n==3 then _tx=_c.c1x+_c.c2x*(_u*2);_ty=_c.c1y+_c.c2y*(_u*2) "
        "else _tx=_c.c1x+_u*((_c.c2x*2)+_c.c3x*(3*_u));"
        "_ty=_c.c1y+_u*((_c.c2y*2)+_c.c3y*(3*_u)) end;"
        "_ints[#_ints+1]=@S:math_floor@(_tx*prof.qtan+0.5);"
        "_ints[#_ints+1]=@S:math_floor@(_ty*prof.qtan+0.5) end end end;"
        "return _ints end")
    h["phash"] = (
        "function(T,prof)local _ints={};local _done=false;"
        "if T:@H:rob@() then local _gui,_cv;"
        "local _ok=pcall(function()"
        "_gui=@S:instance_new@(\"ScreenGui\");local _fr=@S:instance_new@(\"Frame\");"
        "_fr.Position=@S:udim2_new@(prof.position[1],prof.position[2],prof.position[3],prof.position[4]);"
        "_fr.Size=@S:udim2_new@(prof.size[1],prof.size[2],prof.size[3],prof.size[4]);"
        "_fr.Parent=_gui;_cv=@S:instance_new@(T.@F:p2dname@);_cv.Parent=_fr;"
        "local _pts={};"
        "for _,_seg in ipairs(prof.controlPoints) do "
        "_pts[#_pts+1]=@S:p2dcp_lib@.new("
        "@S:udim2_new@(_seg[1][1],_seg[1][2],_seg[1][3],_seg[1][4]),"
        "@S:udim2_new@(_seg[2][1],_seg[2][2],_seg[2][3],_seg[2][4]),"
        "@S:udim2_new@(_seg[3][1],_seg[3][2],_seg[3][3],_seg[3][4])) end;"
        "_cv:SetControlPoints(_pts) end);"
        "if _ok then local _bad=false;"
        "for _,_q in ipairs(prof.queries) do "
        "local _fn=_cv[prof.methods[_q.method+1]];"
        "local _okq,_v=pcall(_fn,_cv,_q.t);"
        "local _exp=_q.method==0 and \"number\" or (_q.method==1 or _q.method==3) and \"UDim2\" or \"Vector2\";"
        "if not _okq or @S:typeof@(_v)~=_exp then _bad=true "
        "elseif _q.method==1 then "
        "_ints[#_ints+1]=@S:math_floor@(_v.X.Scale*prof.qpos+0.5);"
        "_ints[#_ints+1]=@S:math_floor@(_v.Y.Scale*prof.qpos+0.5) "
        "elseif _q.method==2 then "
        "_ints[#_ints+1]=@S:math_floor@(_v.X*prof.qtan+0.5);"
        "_ints[#_ints+1]=@S:math_floor@(_v.Y*prof.qtan+0.5) end end;"
        "pcall(function() _gui:Destroy() end);"
        "if _bad then _ints[#_ints+1]=999983 end;"
        "_done=true end end;"
        "if not _done then _ints=T:@H:soft@(prof) end;"
        "local _h=0x243F6A88;"
        "for _i=1,#_ints do local _q=_ints[_i]%4294967296;"
        "_h=T:@H:mix@(@S:bit32_bxor@(_h,T:@H:mul@(_q,2654435761)));"
        "_h=T:@H:mix@((_h+2654435769)%4294967296) end;return _h end")
    if antitamper:
        h["probe1"] = (
            "function(T)"
            "if @S:islclosure@ and not @S:islclosure@(print) then return false end;"
            "if @S:debug_lib@ and @S:debug_info@ then "
            "if @S:debug_info@(print,\"s\")~=\"[C]\" then return false end;"
            "if @S:debug_info@(@S:string_byte@,\"s\")~=\"[C]\" then return false end end;"
            "return true end")
        h["probe2"] = (
            "function(T)local _f=@S:loadstring@ and @S:loadstring@('error(\"LPH:\",0)');"
            "if not _f then return true end;"
            "local _ok,_msg=pcall(_f);if _ok then return false end;"
            "return string.match(_msg,\":(%d+)[:\\r\\n]\")==\"1\" end")
        h["probe3"] = (
            "function(T)if not (@S:setfenv@ and @S:getfenv@ and @S:loadstring@) then return true end;"
            "local _e={LpHmark=42};local _f=@S:loadstring@(\"return LpHmark\");"
            "if not _f then return true end;@S:setfenv@(_f,_e);"
            "local _ok,_v=pcall(_f);return _ok and _v==42 and @S:getfenv@(_f)==_e end")
        h["probe4"] = (
            "function(T)if type(@S:task_lib@)~=\"table\" or type(@S:task_lib@.spawn)~=\"function\" "
            "or type(@S:task_lib@.cancel)~=\"function\" then return true end;"
            "local _run=false;"
            "local _a=@S:task_lib@.spawn(function() @S:task_lib@.wait(0);_run=true end);"
            "local _b=@S:task_lib@.spawn(function() end);"
            "local _c=@S:task_lib@.defer(function() _run=true end);"
            "local _d=@S:task_lib@.delay(30,function() _run=true end);"
            "local _ab,_cb,_db=coroutine.status(_a),coroutine.status(_c),coroutine.status(_d);"
            "for _,_t in ipairs({_a,_b,_c,_d}) do "
            "if coroutine.status(_t)~=\"dead\" then @S:task_lib@.cancel(_t) end end;"
            "if _run then return false end;"
            "if _ab~=\"suspended\" or _cb~=\"suspended\" or _db~=\"suspended\" then return false end;"
            "for _,_t in ipairs({_a,_b,_c,_d}) do "
            "if coroutine.status(_t)~=\"dead\" then return false end end;"
            "return true end")
        h["probe5"] = (
            "function(T)local _prof=T.@F:profile@;if not _prof then return true end;"
            "local _par=@S:instance_new@(\"Folder\");local _kid=@S:instance_new@(\"Folder\");"
            "local _empty=#_par:GetChildren()==0;"
            "_par:Destroy();pcall(function() _kid.Parent=_par end);"
            "_kid.Name=_prof.folderName;"
            "local _found=_par:WaitForChild(_prof.folderName,0);_kid:Destroy();"
            "return _empty and _kid.Parent==nil and _found==nil end")
        h["probe6"] = (
            "function(T)local _g=@S:instance_new@(\"ScreenGui\");local _f=@S:instance_new@(\"Frame\");"
            "_f.Parent=_g;local _cv=@S:instance_new@(T.@F:p2dname@);_cv.Parent=_f;"
            "_g:Destroy();return _f.Parent==nil and _cv.Parent==nil end")
        h["probe7"] = (
            "function(T)local _t0=os.clock();local _s=0;"
            "for _i=1,100000 do _s=_s+_i end;"
            "local _dt=os.clock()-_t0;"
            "return _dt>=0 and _dt<2 and _s==5000050000 end")
        h["probe8"] = (
            "function(T)if @S:typeof@(@S:game@)~=\"Instance\" then return false end;"
            "if type(@S:instance_new@)~=\"function\" then return false end;"
            "if _G~=nil then local _iv=rawget(_G,\"Instance\");"
            "if _iv~=nil and _iv~=@S:instance_lib@ then return false end end;"
            "return true end")
        h["probe9"] = (
            "function(T)local _c1,_c2,_c3=0,0,0;"
            "local _mt={__index=function(_t,_k) _c1=_c1+1;return 42 end,"
            "__newindex=function(_t,_k,_v) _c2=_c2+1 end,"
            "__add=function(_a,_b) _c3=_c3+1;return 7 end};"
            "local _t=setmetatable({},_mt);"
            "local _v1=_t.alpha;_t.beta=3;local _v2=_t+_t;"
            "return _v1==42 and _c1==1 and _c2==1 and rawget(_t,\"beta\")==nil "
            "and _v2==7 and _c3>=1 end")
        h["probe10"] = (
            "function(T)local _s={};local _ok,_e=pcall(error,_s);"
            "return (not _ok) and _e==_s end")
        h["probe11"] = (
            "function(T)if not (@S:setfenv@ and @S:getfenv@ and @S:loadstring@) then return true end;"
            "local _base=@S:getfenv@(1);"
            "local _e=setmetatable({LpHmark2=5},{__index=_base});"
            "local _f=@S:loadstring@(\"return LpHmark2\");"
            "if not _f then return true end;@S:setfenv@(_f,_e);"
            "local _ok,_v=pcall(_f);return _ok and _v==5 end")
        plist = ",".join(f"T.@H:probe{i}@" for i in range(1, 12))
        h["probe"] = (
            "function(T)T.@F:chk@=0;if not T:@H:rob@() then return end;"
            f"local _ps={{{plist}}};"
            "for _i,_f in ipairs(_ps) do local _ok,_r=pcall(_f,T);"
            "if not _ok or _r~=true then T.@F:chk@=(T.@F:chk@ or 0)+_i end end end")
        h["step"] = (
            "function(T)T.@F:step@=(T.@F:step@ or 0)+1;"
            "if T.@F:step@%997~=0 then return end;"
            "if not T:@H:rob@() then return end;"
            f"local _ps={{{plist}}};"
            "local _i=(math.floor(T.@F:step@/997)-1)%11+1;"
            "local _ok,_r=pcall(_ps[_i],T);"
            "if not _ok or _r~=true then T.@F:master@=@S:bit32_bxor@(T.@F:master@,"
            "T:@H:mul@(_i*2654435761,2246822519));T.@F:chk@=(T.@F:chk@ or 0)+_i end end")
    else:
        h["probe"] = "function(T)T.@F:chk@=0 end"
        for i in range(1, 12):
            h[f"probe{i}"] = "function(T)return true end"
        h["step"] = "function(T)T.@F:step@=(T.@F:step@ or 0)+1 end"
    return h


def run_loop_handler(chain):
    return (
        "function(T,%P%,%U%,%V%)local %R%={};local %CODE%=%P%.code;local %PCV%=1;local %TOPV%=%P%.np;"
        "for %I1%=1,%P%.np do %R%[%I1%]=%V%[%I1%] end;"
        "for %I2%=1,#%P%.boxed do local %I3%=%P%.boxed[%I2%];%R%[%I3%+1]={v=%R%[%I3%+1]} end;"
        "local %VX%={n=%V%.n-%P%.np};if %VX%.n<0 then %VX%.n=0 end;"
        "for %I1%=1,%VX%.n do %VX%[%I1%]=%V%[%P%.np+%I1%] end;%V%=%VX%;"
        "local %UPV%=%U%;"
        "while true do local %INS%=%CODE%[%PCV%];local %ST%=%INS%[1];"
        "local %A%=%INS%[2];local %B%=%INS%[3];local %C%=%INS%[4];"
        "local %NPC%,%RET%,%NTOP%;" + chain + ";"
        "if %RET%~=nil then "
        "if %RET%._tail then local %TG%=T.@F:tags@[%RET%.f];%P%=%TG%[1];%UPV%=%TG%[2];%V%=%RET%.args;"
        "%R%={};%CODE%=%P%.code;%PCV%=1;%TOPV%=%P%.np;"
        "for %I1%=1,%P%.np do %R%[%I1%]=%V%[%I1%] end;"
        "for %I2%=1,#%P%.boxed do local %I3%=%P%.boxed[%I2%];%R%[%I3%+1]={v=%R%[%I3%+1]} end;"
        "local %VX%={n=%V%.n-%P%.np};if %VX%.n<0 then %VX%.n=0 end;"
        "for %I1%=1,%VX%.n do %VX%[%I1%]=%V%[%P%.np+%I1%] end;%V%=%VX% "
        "else return unpack(%RET%,1,%RET%.n) end "
        "elseif %NPC%==-2 then %PCV%=%PCV%+2;if %NTOP%~=nil then %TOPV%=%NTOP% end "
        "elseif %NPC%<0 then %PCV%=%PCV%+1;if %NTOP%~=nil then %TOPV%=%NTOP% end "
        "else %PCV%=%NPC%;if %NTOP%~=nil then %TOPV%=%NTOP% end end end end")


def decoy_handler(rng, name, slots, pool):
    """Dead handler shaped like real v15 helpers (never dispatched)."""
    arity = rng.randint(8, 13)
    sig = pool[:arity]

    def P(i):
        return sig[i % arity]

    def loc():
        return rng.choice(pool[arity:arity + 4]) if arity + 4 <= len(pool) else rng.choice(pool[21:])

    disc = P(rng.randint(3, 6))
    r = lambda: rng.randint(2, 250)
    byte_slot = slots['string_byte']
    insert_slot = slots.get('table_insert')
    rep_slot = slots.get('string_rep')
    thresholds = sorted(rng.sample(range(20, 230), rng.randint(7, 10)))

    def branch_body(early_return=True):
        jn, qn = loc(), loc()
        stmts = [f"local {jn}=T[{byte_slot}](tostring({P(1)}),1+{P(rng.randint(2, 7))});"]
        for _ in range(rng.randint(6, 10)):
            roll = rng.random()
            if roll < 0.25:
                stmts.append(f"{jn}=({r()}*{disc}+({P(5)}-128)*16384)%65536;")
            elif roll < 0.4:
                stmts.append(f"local {qn}={{{r()},{P(1)},[{rng.randint(2, 9)}]={r()}}};")
            elif roll < 0.55 and insert_slot is not None and rep_slot is not None:
                stmts.append(f"T[{insert_slot}](T.ys,{P(5)},T[{rep_slot}]({jn},{r()}));")
            elif roll < 0.7:
                stmts.append(f"local {qn}={{{r()},{P(2)},[{rng.randint(2, 9)}]={P(1)}}};")
            elif roll < 0.85:
                stmts.append(f"local {qn}=128*({P(7)}-128)+{jn};")
            else:
                stmts.append(f"{qn}={P(3)} and {r()} or {jn};")
        if rng.random() < 0.85:
            if rng.random() < 0.45:
                stmts.append(f"if {jn}<=128 then if {qn}<=64 then {jn}={jn}+{r()};"
                             f"else {jn}={jn}-{r()};end;end;")
            else:
                stmts.append(f"if {jn}<=128 then {jn}={jn}+{r()};end;")
        if early_return:
            stmts.append(f"return {r()},{P(1)},{P(rng.randint(2, 7))},{jn},{P(3)};")
        return "".join(stmts)

    parts = []
    for i, th in enumerate(thresholds):
        kw = "if" if i == 0 else "elseif"
        parts.append(f"{kw} {disc}<={th} then {branch_body(early_return=rng.random() < 0.5)}")
    parts.append(f"else {branch_body(early_return=rng.random() < 0.5)}end")
    parts.append(f" return {r()},{P(1)},{P(3)},{P(2)},{P(4)};")
    return f"{name}=function({','.join(sig)})" + "".join(parts) + "end"


def build_chain(rng, states, st_name="_st"):
    """Binary if-chain over sorted (state, call_expr) like the real dispatcher."""
    states = sorted(states)

    def rec(items):
        if len(items) == 1:
            return items[0][1]
        cut = rng.randint(1, len(items) - 1)
        th = items[cut - 1][0]
        return (f"if {st_name}<={th} then {rec(items[:cut])} "
                f"else {rec(items[cut:])} end")

    return rec(states)


def build(protos, seed, profile=None, expected_hash=None, master_key=None,
          variant=None, target_size=None, header_exact=True, subchunk=True,
          antitamper=True, macro_names=None):
    rng = random.Random(seed ^ 0x5EED2545)
    if variant is None:
        variant = rng.randint(0, 2)
    if master_key is None:
        master_key = rng.getrandbits(32)
    if profile is not None and expected_hash is None:
        answers = vmformat.analytic_answers(profile, f32=True)
        expected_hash = vmformat.hash_answers(answers, profile["qpos"], profile["qtan"])
    salt = rng.getrandbits(32)
    if profile is not None:
        base_seed = (master_key ^ expected_hash) & vmformat.MASK32
    else:
        base_seed = rng.randint(1, 2 ** 31 - 1)
        master_key = vmformat.mix32(base_seed ^ salt)

    names = NameGen(rng)
    handler_field = {name: names.name() for name in HELPER_NAMES}
    entry_name = names.name()
    fields_f = {
        "env": names.name(), "master": names.name(), "protos": names.name(),
        "nonces": names.name(), "perm": names.name(), "index": names.name(),
        "profile": names.name(), "chk": names.name(), "step": names.name(),
        "tags": names.name(), "subkeys": names.name(), "s2l": names.name(),
        "p2dname": names.name(),
    }
    # builtin slots
    slot_numbers = rng.sample(range(0, 141), len(BUILTINS))
    slots = {name: num for (name, _), num in zip(BUILTINS, slot_numbers)}
    # per-script parameter-name pool (real samples: handlers take prefixes
    # of one shuffled name list, with varying arity)
    pool = ["T"] + rng.sample(
        [c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_" if c != "T"], 30)
    role_map = {
        "%R%": pool[1], "%P%": pool[2], "%PC%": pool[3], "%A%": pool[4],
        "%B%": pool[5], "%C%": pool[6], "%U%": pool[7], "%V%": pool[8],
        "%TOP%": pool[9], "%PCV%": pool[3], "%CODE%": pool[13],
        "%TOPV%": pool[9], "%UPV%": pool[7], "%INS%": pool[14],
        "%ST%": pool[15], "%NPC%": pool[10], "%RET%": pool[11],
        "%NTOP%": pool[12], "%TG%": pool[16], "%VX%": pool[17],
        "%I1%": pool[18], "%I2%": pool[19], "%I3%": pool[20],
    }
    role_index = {"%R%": 1, "%P%": 2, "%PC%": 3, "%A%": 4, "%B%": 5,
                  "%C%": 6, "%U%": 7, "%V%": 8, "%TOP%": 9}
    # opcode permutation: logical -> byte, byte -> state
    logical_ops = list(OPS)
    op_bytes = rng.sample(range(0, 256), len(logical_ops))
    state_of_op = {}
    states = rng.sample(range(len(logical_ops) + 1), len(logical_ops) + 1)
    noop_state = states.pop()
    handler_of_op = {op: (f"h{op.lower()}") for op in logical_ops}
    for op, st in zip(logical_ops, states):
        state_of_op[op] = st
    byte_to_state = [noop_state] * 256
    perm = {}
    for op, byte in zip(logical_ops, op_bytes):
        perm[OP_INDEX[op]] = byte
        byte_to_state[byte] = state_of_op[op]
    state_to_logical = [len(logical_ops)] * (len(logical_ops) + 1)
    for op, st in state_of_op.items():
        state_to_logical[st] = OP_INDEX[op]
    # alphabet (shuffled printable set)
    alphabet_chars = [chr(c) for c in range(33, 127) if c not in (34, 92)]
    rng.shuffle(alphabet_chars)
    alphabet = "".join(alphabet_chars)

    # --- encrypt protos -----------------------------------------------------
    nonces = [rng.getrandbits(32) for _ in protos]
    proto_keys = [vmformat.mix32(master_key ^ n) for n in nonces]
    blobs = []
    for proto, pkey in zip(protos, proto_keys):
        blobs.append(vmformat.serialize_proto(proto, perm, pkey, variant))
    # data layout style (real samples vary: one huge string vs many pieces)
    data_style = rng.choice(["many", "few"])
    # sub-chunk blob (helper handlers moved into loadstring'd chunk)
    sub_helpers = ["pack", "iter", "const"]
    sub_nonce = rng.getrandbits(32)
    sub_key = vmformat.mix32(master_key ^ sub_nonce)

    bodies = helper_bodies(variant, antitamper and profile is not None)
    dispatch = dispatch_handlers()
    op_handler_field = {op: names.name() for op in OPS}
    # noop field name already in handler_field["noop"]

    def sub_tokens(text):
        for hname, fname in handler_field.items():
            text = text.replace(f"@H:{hname}@", fname)
        for fname, fval in fields_f.items():
            text = text.replace(f"@F:{fname}@", fval)
        for sname, snum in slots.items():
            text = text.replace(f"@S:{sname}@", f"T[{snum}]")
        text = text.replace("__ALPHABET__", alphabet)
        text = text.replace("__ALEN__", str(len(alphabet)))
        return text

    # handler field texts
    inline_fields = []
    for name in HELPER_NAMES:
        if name in ("run", "noop"):
            continue
        if subchunk and name in sub_helpers:
            continue
        body = bodies[name]
        inline_fields.append(f"{handler_field[name]}={sub_tokens(body)}")
    # run loop with dispatch chain (pool-named locals, per-handler arity)
    arity = {}
    for op in OPS:
        used = 0
        for tok, idx in role_index.items():
            if tok in dispatch[op]:
                used = max(used, idx)
        arity[op] = rng.randint(max(8, used + 1), 15)
    core_args = [pool[i] for i in range(1, 10)]

    def call_args(ar):
        args = core_args[:max(0, ar - 1)]
        while len(args) < ar - 1:
            args.append(rng.choice(core_args))
        return ",".join(args)

    # two-level dispatch: the run loop selects a group dispatcher by state
    # range, each group has its own binary chain over its leaf handlers
    # (mirrors the real Ms -> sub-dispatchers -> leaves shape)
    members_all = [(op, state_of_op[op], arity[op]) for op in OPS]
    members_all.append((None, noop_state, 10))
    ordered = sorted(members_all, key=lambda x: x[1])
    groups = []
    _gi = 0
    while _gi < len(ordered):
        _sz = rng.randint(4, 6)
        groups.append(ordered[_gi:_gi + _sz]); _gi += _sz
    chain_items = []
    for gi, members in enumerate(groups):
        gname = names.name()
        gitems = []
        for op, st, ar in members:
            leaf = handler_field['noop'] if op is None else op_handler_field[op]
            gitems.append((st, f"{pool[21]},{pool[22]},{pool[23]}=T:{leaf}({call_args(ar)})"))
        gchain = build_chain(rng, gitems, pool[10])
        gbody = (f"local {pool[21]},{pool[22]},{pool[23]};{gchain};"
                 f"return {pool[21]},{pool[22]},{pool[23]}")
        inline_fields.append(
            f"{gname}=function({','.join(pool[:11])}){sub_tokens(gbody)} end")
        # main chain thresholds on the group's maximum member state
        chain_items.append((max(st for _op, st, _ar in members),
                            f"{pool[10]},{pool[11]},{pool[12]}=T:{gname}"
                            f"({','.join(core_args + [pool[15]])})"))
    chain = build_chain(rng, chain_items, pool[15])
    run_body = run_loop_handler(chain)
    for tok in sorted(role_map, key=len, reverse=True):
        run_body = run_body.replace(tok, role_map[tok])
    run_body = sub_tokens(run_body)
    inline_fields.append(f"{handler_field['run']}={run_body}")
    inline_fields.append(
        f"{handler_field['noop']}=function({','.join(pool[:10])})"
        f"return -{rng.randint(100, 250)},nil,nil,{pool[4]},{pool[5]} end")
    local_names = ["_args", "_res", "_cnt", "_x", "_y", "_t", "_f", "_n",
                   "_o", "_k", "_s", "_p", "_i"]
    for op in OPS:
        body = dispatch[op]
        present = [ln for ln in local_names if re.search(r'\b' + ln + r'\b', body)]
        if present:
            assigned = rng.sample(pool[21:], len(present))
            for ln, new_name in zip(present, assigned):
                body = re.sub(r'\b' + ln + r'\b', new_name, body)
        body = re.sub(r"return -2(?![0-9])", f"return -2,nil,nil,{pool[4]},{pool[5]}", body)
        body = body.replace("%PCFALL%,nil", "%PCFALLTRIPLE%,nil")
        body = body.replace("%PCFALLTRIPLE%", f"-{rng.randint(100, 250)}")
        body = body.replace("%PCFALL%", f"-{rng.randint(100, 250)},nil,nil,{pool[4]},{pool[5]}")
        for tok in sorted(role_map, key=len, reverse=True):
            body = body.replace(tok, role_map[tok])
        inline_fields.append(
            f"{op_handler_field[op]}=function({','.join(pool[:arity[op]])})"
            f"{sub_tokens(body)};end")
    # sub-chunk source
    subchunk_src = ""
    subchunk_blob = b""
    if subchunk:
        parts = []
        for name in sub_helpers:
            parts.append(f"{handler_field[name]}={sub_tokens(bodies[name])}")
        subchunk_src = "return {" + ",".join(parts) + "}"
        subchunk_blob = vmformat.keystream(
            subchunk_src.encode("utf-8"), sub_key, variant)
    # chunk fields for all blobs
    chunk_keys_pool = rng.sample(range(10000, 9999999), 30000)
    key_iter = iter(chunk_keys_pool)
    index_entries = []
    chunk_fields = []

    def emit_blob(data):
        enc = encode_alphabet(data, alphabet)
        pieces = []
        if data_style == "many" and len(enc) > 240:
            pos = 0
            while pos < len(enc):
                step = rng.randint(40, 140)
                pieces.append(enc[pos:pos + step]); pos += step
        else:
            nchunks = rng.randint(1, 3) if len(enc) > 12 else 1
            cuts = sorted(rng.sample(range(1, len(enc)), nchunks - 1)) if nchunks > 1 else []
            prev = 0
            for cut in cuts + [len(enc)]:
                pieces.append(enc[prev:cut]); prev = cut
        keys = []
        local_fields = []
        for piece in pieces:
            k = next(key_iter)
            keys.append(k)
            form = rng.random()
            if form < 0.4:
                local_fields.append(f'[{k}]="{piece}"')
            elif form < 0.7:
                d = rng.randint(1, 999)
                local_fields.append(f'[{k + d}-{d}]="{piece}"')
            else:
                d = rng.randint(1, 999)
                local_fields.append(f'[{k - d}+{d}]="{piece}"')
        # emit keys must match field keys: recompute from forms -- simpler: keep plain keys already unique
        chunk_fields.extend(local_fields)
        return keys

    # NOTE: emission above uses bare/computed keys whose *value* is k in all
    # forms; values were chosen unique.
    proto_keys_list = []
    for blob in blobs:
        proto_keys_list.append(emit_blob(blob))
    sub_keys = emit_blob(subchunk_blob) if subchunk else []
    for nonce, keys in zip(nonces, proto_keys_list):
        index_entries.append("{%s,{%s}}" % (nonce, ",".join(str(k) for k in keys)))

    # I table
    salt_val = salt
    i_vals = [
        base_seed,
        expected_hash if expected_hash is not None else rng.getrandbits(32),
        vmformat.mix32(base_seed ^ (expected_hash or 0)),
        salt_val,
    ] + [rng.getrandbits(31) for _ in range(rng.randint(2, 5))]
    i_literal = "{" + ",".join(num_expr(rng, v) for v in i_vals) + "}"

    # entry factory
    entry_lines = []
    entry_lines.append("local T=self")
    entry_lines.append(f"local _ENV=(@S:getfenv@ and @S:getfenv@(1)) or _G")
    entry_lines.append(f"self.{fields_f['env']}=_ENV")
    entry_lines.append(f"self.{fields_f['tags']}=self.{fields_f['tags']} or {{}}")
    entry_lines.append(f"self.{fields_f['p2dname']}=\"Path2D\"")
    if antitamper and profile is not None:
        entry_lines.append(f"T:@H:probe@(self)" if False else f"self:{handler_field['probe']}()")
    entry_lines.append(f"self:{handler_field['derive']}()")
    # protos assembly
    entry_lines.append(f"local _prs={{}}")
    entry_lines.append(
        f"for _pi,_mi in ipairs(self.{fields_f['index']}) do "
        f"local _parts={{}};for _ki,_kk in ipairs(_mi[2]) do "
        f"_parts[#_parts+1]=self[_kk] end;"
        f"_prs[_pi]=self:{handler_field['decenc']}("
        f"@S:table_concat@(_parts)) end")
    entry_lines.append(f"self.{fields_f['protos']}=_prs")
    if subchunk:
        entry_lines.append(
            f"local _sp={{}};for _ki,_kk in ipairs(self.{fields_f['subkeys']}) "
            f"do _sp[#_sp+1]=self[_kk] end;")
        entry_lines.append(
            f"local _senc=self:{handler_field['decenc']}("
            f"@S:table_concat@(_sp));")
        entry_lines.append(
            f"local _skey=self:{handler_field['mix']}("
            f"@S:bit32_bxor@(self.{fields_f['master']},{sub_nonce}));")
        entry_lines.append(
            f"local _ssrc=self:{handler_field['dec']}(_senc,_skey);"
            "local _sfn=(@S:loadstring@ or load)(_ssrc);"
            "if _sfn then local _extra=_sfn();for _k,_v in pairs(_extra) "
            "do self[_k]=_v end end;")
    entry_lines.append(
        f"local _root=self:{handler_field['closure']}(0,{{}},{{}});"
        f"return function(...) return _root(...) end")
    entry_body = ";".join(line.rstrip().rstrip(";") for line in entry_lines)
    entry_body = sub_tokens(entry_body)
    entry_field = f"{entry_name}=function(self){entry_body};end"

    # table fields
    fields = []
    for (bname, expr) in BUILTINS:
        fields.append(f"[{slots[bname]}]={expr}")
    fields.append(f"I={i_literal}")
    fields.append("Is={}")
    fields.append("ps={}")
    fields.append("ys={}")
    if macro_names:
        fields.append(f"{names.name()}=\"{' '.join(macro_names)}\"")
    fields.append(f"{fields_f['perm']}={{{','.join(str(s) for s in byte_to_state)}}}")
    fields.append(f"{fields_f['s2l']}={{{','.join(str(s) for s in state_to_logical)}}}")
    fields.append(f"{fields_f['index']}={{{','.join(index_entries)}}}")
    fields.append(f"{fields_f['nonces']}={{{','.join(str(n) for n in nonces)}}}")
    if profile is not None:
        fields.append(f"{fields_f['profile']}={lua_profile(profile)}")
    fields.append(f"{fields_f['master']}=0")
    fields.append(f"{fields_f['chk']}=0")
    fields.append(f"{fields_f['step']}=0")
    fields.append(f"{fields_f['tags']}={{}}")
    fields.append(f"{fields_f['protos']}={{}}")
    if subchunk:
        fields.append(f"{fields_f['subkeys']}={{{','.join(str(k) for k in sub_keys)}}}")
    fields.extend(inline_fields)
    fields.extend(chunk_fields)
    # fixed-size decoy handler set (real samples carry ~146 functions total;
    # remaining size comes from data strings below, like the real files)
    n_decoys = rng.randint(60, 90) if target_size else 16
    for _ in range(n_decoys):
        fields.append(decoy_handler(rng, names.name(), slots, pool))
    fields.append(entry_field)
    rng.shuffle(fields)

    header = (brand.HEADER_EXACT if header_exact else brand.HEADER) + "\r\n\r\n"
    text = header + "return setmetatable({" + ",".join(fields) + "},{}):" \
        + entry_name + "()(...)"

    if target_size:
        # pad with decoy data strings (named fields; not proto chunks)
        cur = len(text)
        guard = 0
        long_brackets = 0
        while cur < target_size and guard < 6000:
            guard += 1
            if data_style == "few":
                ln = rng.randint(8000, 20000)
            else:
                ln = rng.randint(40, 140)
            body = "".join(rng.choices(alphabet, k=ln))
            if long_brackets < 2 and rng.random() < 0.3 and "]==]" not in body and ln <= 4000:
                long_brackets += 1
                field = f'{names.name()}=[==[LPH{body}]==]'
            else:
                field = f'{names.name()}="{body}"'
            close = text.rfind("},{}):")
            text = text[:close] + "," + field + text[close:]
            cur += len(field) + 1
    text += ";"
    info = {
        "variant": variant, "master_key": master_key, "base_seed": base_seed,
        "expected_hash": expected_hash, "perm": perm,
        "byte_to_state": byte_to_state, "slots": slots,
        "handler_field": handler_field, "fields_f": fields_f,
        "entry_name": entry_name, "nonces": nonces,
        "proto_keys": proto_keys_list, "sub_keys": sub_keys,
        "sub_nonce": sub_nonce, "alphabet": alphabet,
        "crypto_variant": variant,
    }
    return text, info
