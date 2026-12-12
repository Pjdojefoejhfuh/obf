#!/usr/bin/env python3
"""LpRh Obfuscator - interactive front end for the engine in main.py.

Prompts for a .lua/.luau file, obfuscates it, and writes
<name>.obfuscated.lua next to the source.

Usage:
    lprh.py                       interactive prompt
    lprh.py script.lua            obfuscate one file, then ask again
    lprh.py script.lua --seed 42  extra flags pass through to main.py
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
import time
from pathlib import Path

TOOL = "LpRh Obfuscator"
VERSION = "1.0"
VALID_SUFFIXES = (".lua", ".luau")


def banner() -> str:
    width = 61
    lines = [
        "+" + "-" * width + "+",
        "|  " + f"{TOOL}  v{VERSION}".ljust(width - 2) + "|",
        "|  " + "Lua / Luau protection - v15.2 format".ljust(width - 2) + "|",
        "+" + "-" * width + "+",
    ]
    return "\n" + "\n".join(lines) + "\n"


def parser_path() -> Path | None:
    """Mirror luau_compiler's lookup so the banner tells the truth."""
    here = Path(__file__).resolve().parent
    env = os.environ.get("PES_PARSER") or os.environ.get("LURAPH_PARSER")
    seen: list[Path] = []
    if env:
        seen.append(Path(env))
    seen += [
        here.parent / "bin" / "pes-parser.exe",
        here / "bin" / "pes-parser.exe",
        Path.cwd() / "bin" / "pes-parser.exe",
    ]
    for anc in (*here.parents, *Path.cwd().parents):
        seen.append(anc / "bin" / "pes-parser.exe")
    for cand in seen:
        try:
            if cand.is_file():
                return cand
        except OSError:
            pass
    for name in ("pes-parser", "pes-parser.exe"):
        found = _which(name)
        if found:
            return found
    return None


def _which(name: str) -> Path | None:
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not folder:
            continue
        cand = Path(folder) / name
        try:
            if cand.is_file():
                return cand
        except OSError:
            pass
    return None


def clean_path(raw: str) -> str:
    text = raw.strip().lstrip("\ufeff").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    text = text.strip()
    return os.path.expandvars(os.path.expanduser(text))


def output_for(src: Path) -> Path:
    """<name>.obfuscated.lua next to the source, never clobbering."""
    cand = src.parent / (src.stem + ".obfuscated.lua")
    n = 2
    while cand.exists():
        cand = src.parent / (src.stem + f".obfuscated-{n}.lua")
        n += 1
    return cand


def human(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB"


def ask(prompt: str) -> str:
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return "q"


def pick_file(seed: str = "") -> Path | None:
    """Return a usable source path, or None to quit."""
    raw = seed
    while True:
        if not raw:
            raw = ask("\n  Fichier .lua / .luau a obfusquer (glisse-le ici, q pour quitter) : ")
        text = clean_path(raw)
        raw = ""
        if not text or text.lower() in ("q", "quit", "exit"):
            return None
        src = Path(text)
        if not src.is_absolute() and not src.exists():
            cand = Path.cwd() / src
            if cand.exists():
                src = cand
        if src.is_dir():
            print(f"  ! {src} est un dossier, pas un fichier.")
            continue
        if not src.exists():
            print(f"  ! introuvable : {src}")
            continue
        if src.suffix.lower() not in VALID_SUFFIXES:
            print(f"  ! extension {src.suffix or '(aucune)'} - attends un .lua ou un .luau.")
            continue
        if src.stat().st_size == 0:
            print("  ! le fichier est vide.")
            continue
        return src


def obfuscate(src: Path, extra: list[str], engine) -> bool:
    out = output_for(src)
    size_in = src.stat().st_size
    if out.resolve() == src.resolve():
        print("  ! la sortie ecraserait l'entree, abandon.")
        return False

    print(f"\n  source : {src}  ({human(size_in)})")
    print(f"  sortie : {out}")
    print("  travaille...", end="", flush=True)

    started = time.perf_counter()
    code = 0
    problem = ""
    log = io.StringIO()
    try:
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            code = engine.main([str(src), "-o", str(out), *extra]) or 0
    except SystemExit as exc:
        if isinstance(exc.code, int):
            code = exc.code
        elif exc.code is None:
            code = 0
        else:
            code = 1
            problem = str(exc.code)
    except Exception as exc:  # noqa: BLE001 - surface anything the engine throws
        code = 1
        problem = f"{type(exc).__name__}: {exc}"
    elapsed = time.perf_counter() - started

    if code != 0 or not out.exists() or out.stat().st_size == 0:
        print(f"\r  echec (code {code}).                                    ")
        details = problem or log.getvalue().strip()
        if details:
            print("  " + details.replace("\n", "\n  "))
        return False

    size_out = out.stat().st_size
    ratio = size_out / size_in if size_in else 0
    first = ""
    try:
        with out.open("r", encoding="utf-8", errors="replace") as handle:
            first = handle.readline().strip()
    except OSError:
        pass

    print(f"\r  termine en {elapsed:.1f} s.                    ")
    print(f"  resultat : {out}")
    print(f"  taille   : {human(size_out)}  (x{ratio:.1f} la source)")
    if first:
        print(f"  entete   : {first}")
    return True


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # First bare argument is a file (drag & drop); the rest are engine flags.
    takes_value = {
        "-o", "--output", "--seed", "--engine", "--antitamper-profile",
        "--target-size", "--crypto-variant",
    }
    seed = ""
    extra: list[str] = []
    i = 0
    while i < len(args):
        item = args[i]
        if item.startswith("-"):
            extra.append(item)
            if item in takes_value and i + 1 < len(args):
                extra.append(args[i + 1])
                i += 1
        elif not seed and Path(clean_path(item)).is_file():
            seed = item
        else:
            extra.append(item)
        i += 1

    print(banner())
    found = parser_path()
    if found:
        print(f"  moteur : VM (bytecode Luau) - parser {found}")
    else:
        print("  moteur : legacy (source encodee) - bin\\pes-parser.exe absent")
        print("           (copie l'exe dans bin\\ pour activer le moteur VM)")

    done = 0
    failed = 0
    while True:
        src = pick_file(seed)
        seed = ""
        if src is None:
            break
        try:
            import main as engine
        except Exception as exc:  # noqa: BLE001
            print(f"  ! impossible de charger main.py : {exc}")
            return 1
        if obfuscate(src, extra, engine):
            done += 1
            again = ask("\n  Obtenir un autre fichier ? [o/N] : ").strip().lower()
            if again not in ("o", "oui", "y", "yes"):
                break
        else:
            failed += 1
            retry = ask("\n  Reessayer ? [O/n] : ").strip().lower()
            if retry in ("n", "non", "no"):
                break

    if done:
        print(f"\n  {done} fichier(s) obfusque(s). Bonne journee.")
    else:
        print("\n  rien n'a ete obfusque.")
    return 1 if failed and not done else 0


if __name__ == "__main__":
    raise SystemExit(main())
