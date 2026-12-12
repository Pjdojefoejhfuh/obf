#!/usr/bin/env python3
"""End-to-end tests for the Luraph 15.2 (clone) VM engine.

For every case: obfuscate with the VM engine, run original and obfuscated
with the workspace Luau runner (bin/pes-runner.exe), compare rc/stdout;
then statically decompile the obfuscated file and compare again.

Usage:  python tests/run_vm_tests.py   (from the luraph clone/ directory
or anywhere; paths are resolved relative to this file)
"""
import subprocess
import sys
import tempfile
from pathlib import Path

CLONE = Path(__file__).resolve().parent.parent
ROOT = CLONE.parent
RUNNER = ROOT / "bin" / "pes-runner.exe"
MAIN = CLONE / "main.py"
DECOMPILER = CLONE / "decompile_vm.py"


def run_luau(path):
    r = subprocess.run([str(RUNNER), str(path)], capture_output=True, text=True, timeout=90)
    return r.returncode, r.stdout, r.stderr


CASES = {
    "hello": 'print("hello", 1+2)\nlocal x=5\nprint(x*3)\nreturn x',
    "funcs": 'local function add(a,b) return a+b end\nprint(add(2,3))\nlocal function var(...) return ... end\nprint(var(1,2,3))\nprint(select("#", var(9,8)))',
    "closures": 'local function counter() local n=0 return function() n+=1 return n end end\nlocal c=counter()\nprint(c(),c(),c())',
    "loops": 'local s=0\nfor i=1,10 do s+=i end\nprint(s)\nfor i=10,1,-3 do print(i) end\nlocal i=0\nwhile i<3 do i+=1 end\nprint(i)\nrepeat i-=1 until i<=0\nprint(i)',
    "tables": 'local t={1,2,3,x=9,[5]=5}\nprint(#t,t.x,t[5])\nfor k,v in pairs(t) do print(k,v) end',
    "control": 'local function f(x) if x<2 then return "small" elseif x<5 then return "mid" else return "big" end end\nprint(f(1),f(3),f(9))\nprint(true and 5 or 6)\nprint(nil or "dflt")',
    "multiret": 'local function g() return 1,2,3 end\nlocal a,b,c=g()\nprint(a,b,c)\nprint(g())\nlocal x,y=(g())\nprint(x,y)',
    "strings": 'local s="hi".."!"..42\nprint(s,#s)\nprint(s:sub(1,2))\nlocal n=7\nprint(`val={n} end`)',
    "methods": 'local t={v=10}\nfunction t:get() return self.v end\nfunction t:add(x) self.v+=x return self end\nprint(t:add(5):get())',
    "breakcont": 'for i=1,10 do if i==3 then continue end if i>6 then break end print(i) end\nlocal i=0\nwhile true do i+=1 if i<3 then continue end break end\nprint("i",i)',
    "fib": 'local function fib(n) if n<2 then return n end return fib(n-1)+fib(n-2) end\nfor i=0,10 do print(fib(i)) end',
    "tailrec": 'local function loop(n,acc) if n==0 then return acc end return loop(n-1,acc+n) end\nprint(loop(5000,0))',
    "loopcapture": 'local fs={}\nfor i=1,5 do fs[i]=function() return i end end\nfor i=1,5 do print(fs[i]()) end',
    "sharedup": 'local function pair() local n=100 return function() return n end, function(x) n=x end end\nlocal g,s=pair() s(7) print(g())',
    "genfor": 'for k,v in pairs({a=1,b=2}) do print(k,v) end\nlocal c=0\nfor v in function() c+=1 if c>3 then return nil end return c*10 end do print(v) end\nfor k,v in next,{x=5} do print(k,v) end',
    "numfor": 'for i=1,3 do i=99 print(i) end\nfor i=0,1,0.25 do print(i) end\nfor i=3,3 do print("once",i) end',
    "repeatlocal": 'local i=0\nrepeat local step=2 i+=step until i>=6\nprint(i)',
    "compoundidx": 'local t={n=1}\nlocal function k() print("k") return "n" end\nt[k()]+=10\nprint(t.n)\nlocal a=5 a//=2 print(a) a%=2 print(a) a^=3 print(a)',
    "andorvals": 'print(false and 1, nil and 2, 0 and 3, "" or 4, false or 5)\nlocal x=0\nprint(x and "zero-truthy")',
    "errors": 'local ok,err=pcall(function() error("boom") end)\nprint(ok, type(err))\nlocal ok2=pcall(function() return 1+"x" end)\nprint(ok2)\nprint(pcall(error,"e2"))',
    "metamethods": 'local mt={__add=function(a,b) return a.v+b.v end,__index={greet=function(s) return "hi "..s.v end},__call=function(s,x) return s.v+x end}\nlocal o=setmetatable({v=3},mt)\nprint(o+o, o:greet(), o(4))',
    "coroutine": 'local co=coroutine.create(function(a) local b=coroutine.yield(a+1) return b+1 end)\nprint(coroutine.resume(co,10))\nprint(coroutine.resume(co,20))',
    "types": '--!strict\ntype P={x:number,y:string}\nlocal function f(p:P):number return p.x end\nconst K=21\nprint(f({x=K,y="s"}), (K*2)::number)',
    "swap": 'local a,b=1,2\na,b=b,a\nprint(a,b)\nlocal function g() return 10,20 end\na,b=g(),b\nprint(a,b)\na=select(2,g())\nprint(a)',
    "nestedexpr": 'print((((1+2))*((3+4)))-((5)))\nprint(2^3^2)\nprint(-2^2)\nprint(10%3%2)\nprint(1<2 and 3<=3 and 4>3 and 5>=5 and 6==6 and 7~=8)',
    "concat_chain": 'print("a".."b"..1 .. 2.5 .. "z")',
    "ifexpr": 'local function s(x) return if x>0 then "pos" elseif x<0 then "neg" else "zero" end\nprint(s(1),s(-1),s(0))',
    "tablemulti": 'local function g() return 4,5,6 end\nlocal t={1,g(),9}\nprint(#t,t[1],t[2],t[3],t[4],t[5])\nlocal u={g()}\nprint(#u,u[3])',
    "varargmid": 'local function f(a,...) local t={...} return a,#t,t[2] end\nprint(f(1,2,3,4))\nprint(f(1))\nlocal function g(...) return f(0,...) end\nprint(g(9,8))',
    "deepclosure": 'local function a() local x=1 return function() local y=2 return function() x+=10 y+=20 return x,y end end end\nlocal mid=a() local inner=mid() print(inner()) print(inner())',
    "strings2": 'print("a\\tb\\nc\\x41\\u{42}")\nprint([[long\nstr]])\nprint(\'single\')',
    "emptyfn": 'local function e() end\nprint(e())\nlocal function r() return end\nprint(r())\nprint((function() end)())',
    "globalassign": 'GG=123\nprint(GG)\n_GG2={}\nfunction GG2.m() return 7 end\nprint(GG2.m())',
    "shadow": 'local x=1\ndo local x=2 print(x) end\nprint(x)\nif true then local x=3 print(x) end\nprint(x)',
}

# macros exist only pre-obfuscation: original errors, obfuscated must work
MACRO_CASES = {
    "macro_id": ('print(LPH_JIT(42), LPH_ENCRYPT_STRING("s"), LPH_ENCRYPT_NUMBERS(7))', "42\ts\t7\n"),
    "macro_noup": ('local v="outer"\nlocal f=LPH_NO_UPVALUES(function() return v end)\nprint(f())', "nil\n"),
}

OPTION_SETS = [
    ("variant0", ["--crypto-variant", "0"]),
    ("variant1", ["--crypto-variant", "1"]),
    ("variant2", ["--crypto-variant", "2"]),
    ("noantitamper", ["--no-antitamper"]),
    ("stored1", ["--antitamper-profile", "1"]),
    ("stored3", ["--antitamper-profile", "3"]),
    ("stored6", ["--antitamper-profile", "6"]),
    ("nosubchunk", ["--no-subchunk"]),
    ("clonetag", ["--clone-tag"]),
    ("pad60k", ["--target-size", "60000"]),
]


def check(name, src, args, seed, td, expect_obf_stdout=None):
    orig = td / f"{name}.luau"
    orig.write_text(src, encoding="utf-8")
    obf = td / f"{name}.obf.lua"
    r = subprocess.run([sys.executable, str(MAIN), str(orig), "-o", str(obf),
                        "--seed", str(seed), "--engine", "vm"] + args,
                       cwd=str(CLONE), capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        print(f"[FAIL] {name}: obfuscator rc={r.returncode} {r.stderr.strip()[:300]}")
        return False
    rc2, o2, e2 = run_luau(obf)
    if expect_obf_stdout is not None:
        ok = rc2 == 0 and o2 == expect_obf_stdout
        print(f"[{'OK' if ok else 'FAIL'}] {name} (macro)")
        if not ok:
            print("  obf rc", rc2, "out:", repr(o2[:300]), "err:", e2[:400])
        return ok
    rc1, o1, e1 = run_luau(orig)
    ok = rc1 == rc2 and o1 == o2
    if not ok:
        print(f"[FAIL] {name}: orig rc={rc1} {o1[:200]!r} | obf rc={rc2} {o2[:200]!r} err={e2[:400]}")
        return False
    # static decompile must reproduce behavior too
    dec = td / f"{name}.dec.lua"
    r = subprocess.run([sys.executable, str(DECOMPILER), str(obf), "-o", str(dec)],
                       cwd=str(CLONE), capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        print(f"[FAIL] {name}: decompile rc={r.returncode} {r.stderr.strip()[:300]}")
        return False
    rc3, o3, e3 = run_luau(dec)
    ok = rc1 == rc3 and o1 == o3
    print(f"[{'OK' if ok else 'FAIL'}] {name}")
    if not ok:
        print(f"  dec rc={rc3} out={o3[:200]!r} err={e3[:400]}")
    return ok


def main():
    if not RUNNER.is_file():
        print(f"pes-runner not found at {RUNNER}", file=sys.stderr)
        return 2
    results = {}
    with tempfile.TemporaryDirectory(prefix="luraphclone-tests-") as tdname:
        td = Path(tdname)
        for name, src in CASES.items():
            results[name] = check(name, src, ["--no-pad"], 7, td)
        for name, (src, expected) in MACRO_CASES.items():
            results[name] = check(name, src, ["--no-pad"], 7, td, expect_obf_stdout=expected)
        rep = 'local function f(x) return x*2+1 end\nfor i=1,3 do print(f(i)) end\nreturn "done"'
        for label, args in OPTION_SETS:
            results["opt_" + label] = check("opt_" + label, rep, ["--no-pad"] if "--target-size" not in args else args, 99, td)
        # legacy engine regression
        orig = td / "legacy.luau"
        orig.write_text('print("legacy", 2+3)\nlocal x=4\nprint(x*x)\n', encoding="utf-8")
        obf = td / "legacy.obf.lua"
        r = subprocess.run([sys.executable, str(MAIN), str(orig), "-o", str(obf),
                            "--seed", "42", "--engine", "legacy"],
                           cwd=str(CLONE), capture_output=True, text=True, timeout=60)
        rc1, o1, _ = run_luau(orig)
        rc2, o2, e2 = run_luau(obf) if r.returncode == 0 else (None, "", r.stderr)
        results["legacy"] = r.returncode == 0 and rc1 == rc2 and o1 == o2
        print(f"[{'OK' if results['legacy'] else 'FAIL'}] legacy {e2[:200] if not results['legacy'] else ''}")
    failed = [k for k, v in results.items() if not v]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
