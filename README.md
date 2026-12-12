# LpRh Obfuscator

A Lua/Luau obfuscator that produces Luraph v15.2-shaped files with a real
bytecode VM (own instruction set, own implementation). Generated files start
with the byte-identical real Luraph header by default:

```
-- This file was protected using 7LrXh Obfuscator v15.2 [https://voltrzi.lovable.app/]
```

The header comes from `brand.py` (single place, used by both engines). Pass
`--clone-tag` for the older `(clone)` spelling.

## Quick start (Windows)

Double-click `start.bat`, drop a `.lua` / `.luau` file on the window (or paste
its path) and press Enter. The result is written next to the source as
`<name>.obfuscated.lua` and the window stays open so you can read the output.

You can also drag a file straight onto `start.bat`, or run it with arguments:

```bat
start.bat "C:\path\to\script.lua"
start.bat "C:\path\to\script.lua" --seed 42 --engine legacy
```

`start.bat` only checks for Python 3 and hands over to `lprh.py`, which asks
for the file. `lprh.py script.lua` works on its own too.

## Command line

Requires the workspace Luau parser (`../bin/pes-parser.exe`, or set
`PES_PARSER`) for the VM engine; without it `--engine auto` falls back to
the legacy engine.

## Usage

```powershell
python main.py a.lua -o e.lua
```

Options:

- `-o / --output` — output file (default: `<input>.obfuscated.lua`)
- `--engine auto|vm|legacy` — `vm` (default in auto): compile to bytecode
  and execute it in the generated VM; `legacy`: original source-encoding
  engine (also the auto fallback when a script uses unsupported syntax)
- `--new` — our VM engine (strict, no legacy fallback) + our fresh
  anti-tamper (new per-seed profile instead of stored rotation)
- `--old` — original legacy engine + stored original anti-tamper
  profiles (conflicts with `--fresh-antitamper`). Reference originals
  are kept as `vm_original.lua.txt` / `anti_tamper_original.lua.txt`
  (the full real VM template expects the real proto-stream payload
  format, so the working `--old` path uses the legacy template +
  extracted stored profiles in `antitamper_profiles.json`)
- `--seed N` — master seed (everything else is derived from it:
  opcode/slot permutation, crypto variant, chunk layout, Path2D profile)
- `--antitamper-profile N` — force a stored Luraph 15.2 anti-tamper
  profile (1, 2, 3, 5, 6); VM default rotates the stored workspace
  profiles by seed, `--fresh-antitamper` generates a fresh one instead
- `--no-antitamper` — no profile, no probes (key derives from seeds only)
- `--clone-tag` — `(clone)` header spelling
- `--target-size N` / `--no-pad` — padding target (decoy handlers + data
  strings; VM default randomized ~230–520 KB, like real samples)
- `--no-subchunk` — keep all helper handlers inline instead of moving
  some into a loadstring'd sub-chunk
- `--crypto-variant 0|1|2` — keystream variant (default: randomized)

(`auto` falls back to the legacy engine with a warning when the VM
compiler cannot handle a script; `--engine vm` fails hard instead.)

Discord: the bot in `../bot` exposes this as the `.obf` command.

## VM engine — how it works

1. **Compile.** The source is parsed with the Luau AST parser
   (`luau_compiler.py`) and compiled to a custom register bytecode:
   locals/upvalues (boxed cells for captured locals), closures, tail
   calls, multi-value expansion, generalized/numeric iteration,
   interpolated strings, `continue`, compound assignment, Luau types
   (stripped). `LPH_*` macros are expanded at compile time:
   `LPH_NO_UPVALUES(fn)` compiles `fn` without upvalue capture (outer
   locals become globals), `LPH_JIT` / `LPH_ENCRYPT_STRING` /
   `LPH_ENCRYPT_NUMBERS` are identity markers. Macro name strings are
   embedded in the output table, like the official sample.
2. **Encrypt per proto.** Each function proto is serialized (code,
   upvalue descriptors, child ids, a structural outline) and encrypted
   with a per-proto keystream (seeded from the Path2D-derived master
   key). Constants live in a separate blob, each entry XORed with its
   own key and **decoded lazily on first use**. Child protos are
   deserialized lazily on `CLOSURE`. Blobs are split into shuffled
   chunks under computed numeric keys.
3. **Run in a real VM.** The output is one inline
   `return setmetatable({...},{}):Entry()(...)` table on a single line
   (CRLF header + blank line, `;` tail — measured against real samples):
   ~70 permuted numeric builtin slots, a permuted opcode→state table,
   per-script parameter-name pools (handlers take pool prefixes with
   varying arity, like the real files), one handler per opcode reached
   through a two-level dispatch (run loop → group dispatchers → leaf
   handlers, binary if-chains at both levels), helper handlers
   (serialization readers, constant/protos deserializers, key mixing,
   iterator selection), a loadstring'd sub-chunk holding some helpers,
   ~150 functions total, and decoy handlers + decoy data strings
   padding the file to real-sample size (280–440 KB).
4. **Path2D key derivation.** The master key is
   `base_seed XOR hash(quantized Path2D answers)`. In Roblox the answers
   come from a real `Path2D` instance built from the profile's control
   points; elsewhere an equivalent software cubic-Bezier model runs
   (same math as `core/pes_luasym.py`). Quantization is coarse and the
   builder computationally guarantees margins from rounding boundaries,
   so float32/float64/engine differences cannot flip a derived bit.
   Wrong answers silently produce a wrong key.
5. **Anti-tamper suite.** Eleven rotating probes run at bootstrap and
   periodically during execution, interlocked into the master key:
   C-closure checks (`islclosure`, `debug.info`), error-line pattern,
   `setfenv`/`getfenv` round-trips (incl. `__index`-env forwarding),
   `task.spawn/defer/delay/cancel` scheduler check with before/after
   thread-status snapshots, destroyed-folder lifecycle, destroy-detach
   lifecycle, spin/clock sanity, `typeof`/identity checks, metamethod
   invocation counters, and error-object identity. The Path2D derivation
   runs **every** profile query (analytic ones feed the key; arc-length
   and length queries are type-asserted probes whose failure poisons
   the derived hash). Failures silently corrupt key material for future
   proto/constant decodes. Outside Roblox the engine-dependent probes
   are skipped (software Path2D derivation still applies). Like the real
   thing, running the file under a *mocked* engine (e.g. an envlog
   trace) can trip probes — use the static decompiler for those.

Output runs the original script unchanged (verified: `tests/`).

## Legacy engine

The original pipeline is still available with `--engine legacy`:
integer literals rewritten as expressions, whole-source XOR encryption
with a rolling LCG, 2-char alphabet encoding, decoded and `loadstring`ed
by a Luraph-shaped loader table with one stored anti-tamper profile.
It needs no parser and runs in plain Lua/Luau; the VM engine targets
Luau (`bit32`/`buffer`).

## Devirtualization

VM-engine files carry the exact real header and are detected as
**Luraph v15.2** (`luraph_v15` plugin, 1.00). The project's devirtualizer
(`UwUfscator.js` → `src/pes-driver.js`) statically decodes them through
`src/pes-clone-decode.js`, which spawns `decompile_vm.py`: it extracts
the alphabet/seeds/index/opcode tables, derives the master key from the
embedded expected hash (bypassing the runtime probes), decrypts every
proto and constant, and decompiles the bytecode back to Lua using the
encrypted structural outline. Legacy-engine files still route to the
`luraph_clone` plugin and its built-in JS decoder. Real Luraph samples
are unaffected by either path.
`src/pes-antitamper.js` + the offline Path2D model in
`core/pes_luasym.py` neutralize the stored profiles in real 15.2 scripts.

## Tests

```powershell
python tests/run_vm_tests.py
```

47 cases: obfuscate → run with `bin/pes-runner.exe` → compare original,
then statically decompile → compare again. Covers closures/upvalues,
tail calls, generalized iteration, metamethods, coroutines, macros,
all crypto variants, stored profiles, sub-chunk on/off, padding, and
the legacy engine.

## Remaining honest gaps vs. real Luraph 15.2

- Our VM is our own design (register machine, ~44 opcodes, handler-call
  dispatch). It is shaped like the real samples but is not byte- or
  layout-identical to Luraph's internal VM, and runs ~20× slower than
  native Luau on compute loops.
- Path2D derivation uses analytic queries only (position/tangent);
  arc-length queries are probe-only. A software fallback exists when
  the real Path2D call fails, to avoid breaking scripts on engine
  differences.
- Static devirtualization remains possible (by design, for this
  workspace's devirtualizer): keys and the proto outline are in the
  file. Real Luraph's entanglement is much deeper.
- The compiler covers the Luau surface the parser accepts except a few
  exotic declarations (`declare` statements etc.), which fall back to
  the legacy engine in `auto` mode.
