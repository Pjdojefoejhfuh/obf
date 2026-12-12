# Obf (clone) vs Real Luraph 15.2 — side-by-side for the same input scripts

Inputs: `Luraph-test/15.2/deobfuscated/1.pes.luau` and `2.pes.luau` (the scripts behind the real samples).
Real outputs: `Luraph-test/15.2/obfuscated/1.txt` / `2.txt`. Ours: `obf1.lua` / `obf2.lua` in this folder (seed 42, defaults).

| Metric | Real 1 | Ours 1 | Real 2 | Ours 2 |
|---|---|---|---|---|
| Size (bytes) | 279,931 | 292,450 | 439,883 | 298,852 |
| Lines | 3 | 3 | 3 | 3 |
| Functions (=function) | 146 | 175 | 146 | 168 |
| Distinct slot builtins (regex) | 68 | 63 | 68 | 63 |
| String literals | 28 | 53 | 1,737 | 51 |
| String chars total | 54,423 | 24,712 | 146,786 | 49,035 |
| Longest quoted string | 39,255 | 11,541 | 700 | 19,367 |
| Long-bracket strings | 1 | 1 | 1 | 3 |
| `if` count | 907 | 1,255 | 1,592 | 1,181 |
| `return` count | 542 | 621 | 577 | 578 |

Header (all four): `-- This file was protected using Luraph Obfuscator v15.2 [https://lura.ph/]` — byte-identical.

Tail: real `...;end;end},{}):Ms()(...);` · ours `...q6k/qo?W"},{}):V()(...);`

## Token counts

| Token | Real 1 | Ours 1 | Real 2 | Ours 2 |
|---|---|---|---|---|
| `LPH!` | 0 | 0 | 0 | 0 |
| `__LPH__` | 0 | 0 | 0 | 0 |
| `"LPH:"` | 2 | 1 | 2 | 1 |
| `task.` | 0 | 0 | 0 | 0 |
| `Instance.new` | 0 | 1 | 0 | 1 |
| `Path2D` | 1 | 2 | 0 | 2 |
| `GetPositionOnCurve` | 0 | 0 | 0 | 0 |
| `debug.info` | 0 | 1 | 0 | 1 |
| `islclosure` | 0 | 1 | 0 | 1 |
| `getfenv` | 0 | 1 | 2 | 1 |
| `setfenv` | 0 | 1 | 1 | 1 |
| `loadstring` | 1 | 1 | 0 | 1 |
| `buffer.` | 27 | 24 | 27 | 24 |
| `bit32.` | 10 | 13 | 10 | 13 |
| `setmetatable` | 2 | 3 | 2 | 3 |
| `string.pack` | 1 | 1 | 1 | 1 |

## Signature shapes (most common)

- **real1**: `function(T,I,U,l,z,w,_,h,j,p)` ×24; `function(T,I,U,l,z,w,_,h)` ×21
- **obf1**: `function(T,P,o,W,g,z,w,x,_,Z,j,L,Q)` ×29; `function(T,P,o,W,g,z,w,x,_,Z,j,L)` ×25
- **real2**: `function(W,i,B,c,E,Y,a,t,u,M)` ×23; `function(W,i,B,c,E,Y,a,t,u,M,T)` ×17
- **obf2**: `function(T,P,o,W,g,z,w,x,_,Z,j,L,Q)` ×32; `function(T,P,o,W,g,z,w,x,_,Z,j,L)` ×25

## First bytes of the giant line

**real1**: `return setmetatable({[85]=vector.create,r=function(T,I,U,l,z,w,_,h)if z<=107 then if z<=106 then local j=T[99](I,_);return j<128 and 96 or 35,I,l,j,_;else local j=128*(h-128);return 152,(w-128)*16384+`

**obf1**: `return setmetatable({Ud=function(T,P,o,W,g,z,w,x)if w<=22 then local _=T[77](tostring(P),1+W);T[59](T.ys,z,T[84](_,47));local L=128*(x-128)+_;L=W and 111 or _;local L={61,o,[2]=P};_=(16*w+(z-128)*1638`

**real2**: `return setmetatable({t=function(W,i,B,c,E,Y,a,t,u,M,T)if T then if B<=40 then local T=c-128;local s=(E-128)*128+(Y*16384+T);return 84,3+i,M,t,s;else local Y=W[48](a,3+i);local W,a,T,s,l=128*(t-128),(c`

**obf2**: `return setmetatable({yv=function(T,P,o,W,g,z,w,x,_,Z,j,L)if z<=32 then local H=T[77](tostring(P),1+z);local Q=128*(x-128)+H;H=(89*z+(z-128)*16384)%65536;local Q=128*(x-128)+H;local Q={146,P,[2]=14};lo`

## Verdicts

- Detection (`pes-detect`): ours → `luraph_v15` (“Luraph v15.2”, 1.00), same as real; legacy-engine clone files still detect as `luraph_clone`.
- Devirtualizer (`UwUfscator.js`): ours static-decodes cleanly through the v15 path and the result runs identically; real samples need trace/lift (partial).
- Plain Luau (`pes-runner`): ours1 runs; real1 errors (needs Roblox env). Ours2 matches its source script's error.
- Remaining differences: handler fallthrough returns are encoded literals decoded by our dispatcher (real handlers return threaded state values); `if` density still lower than real2; a few plain tokens (`Path2D` in a slot + class-name field, `debug.info` ×1 in a slot); ours still runs without a Roblox environment and is statically devirtualizable by design. Not identical bytes — same observable shape, own VM implementation.
