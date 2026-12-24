#!/usr/bin/env python3
"""Every test file is in exactly one suite (04, Requirement 5; D83i).

`tests/suites.toml` holds three lists, `product`, `pipeline` and `documents`, and
`tests/conftest.py` marks each test from them. This fails, naming the file, when a
`tests/test_*.py` is in no list or in two, when a list names a file that is not
there, and when one of the three lists is missing.

    python3 scripts/check_tests.py                # verify this repository
    python3 scripts/check_tests.py --root <dir>   # another tree with a tests/ folder

It also reads each test file's syntax tree for four calls that make a result depend
on the machine and not on the change (Requirement 4.5; D83j):

    gettempdir            the machine's temporary folder, which every process shares
    ps, volume ls         every container or volume, or the ones a name every Scan Run
                          shares picks out; a filter must hold a name the test made
    glob, rglob, iterdir  on a folder of the repository, where a developer's untracked
                          files lie; `tests/tracked.py` gives git's list
    valvur                started by its bare name, which is whatever the PATH holds;
                          `tests/beside.py` gives this tree's

A use that is sound stays through an entry under `[[allowed]]` in `suites.toml`, with
its `file`, its `call` and a `reason`. An entry with no reason, or that nothing uses,
is a fault as well.

Exit 0, or 1 with one `file:line: reason` line for each fault.
"""

from __future__ import annotations

import argparse
import ast
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SUITES = ("product", "pipeline", "documents")


def faults(root: Path) -> list[str]:
    """What is wrong with `root`'s `tests/suites.toml`, one line each, in a fixed order."""
    tests = root / "tests"
    table = tests / "suites.toml"
    if not table.is_file():
        return ["tests/suites.toml: not there"]
    listed = tomllib.loads(table.read_text(encoding="utf-8"))
    found = [f"tests/suites.toml: no list named {suite}" for suite in SUITES
             if not isinstance(listed.get(suite), list)]
    suites_of: dict[str, list[str]] = {}
    for suite in SUITES:
        for name in listed.get(suite) or []:
            suites_of.setdefault(name, []).append(suite)
    on_disk = sorted(path.name for path in tests.glob("test_*.py"))
    for name in on_disk:
        suites = suites_of.get(name, [])
        if not suites:
            found.append(f"tests/{name}: in no suite")
        elif len(suites) > 1:
            found.append(f"tests/{name}: in two suites, {' and '.join(suites)}")
    for name in sorted(set(suites_of) - set(on_disk)):
        found.append(f"tests/{name}: listed in {suites_of[name][0]}, and not there")
    return found


WALKS = ("glob", "rglob", "iterdir")
STARTS = ("run", "Popen", "call", "check_call", "check_output")


WRAPS = ("Path", "PurePath", "str", "sorted", "list", "tuple", "set")


def _is_path_of_the_repository(node: ast.AST, held: set[str]) -> bool:
    """Whether an expression is a path below the repository's root: a name that holds
    one, or what `/`, an attribute, an index, a method or a plain wrapper makes of one.
    What some other function returns for one is not: a copy in a temporary folder is
    the test's own."""
    if isinstance(node, ast.Name):
        return node.id in held
    if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
        return _is_path_of_the_repository(node.value, held)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_path_of_the_repository(node.left, held)
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr not in WRAPS:
            return _is_path_of_the_repository(func.value, held)
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        return name in WRAPS and bool(node.args) and _is_path_of_the_repository(node.args[0], held)
    return False


def _of_the_repository(tree: ast.Module) -> set[str]:
    """The names in one file that hold a path of the repository: assigned from
    `__file__` or from another such name, or a parameter some call in the file gives
    one to. By name and without order, so a name that holds one anywhere in the file
    holds one everywhere in it: in doubt a walk is refused, never passed."""
    functions = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    held = {"__file__"}
    while True:
        found = set(held)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if _is_path_of_the_repository(node.value, held):
                    found |= {t.id for t in targets if isinstance(t, ast.Name)}
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                called = functions.get(node.func.id)
                if called is None:
                    continue
                parameters = [a.arg for a in called.args.posonlyargs + called.args.args]
                for parameter, given in zip(parameters, node.args, strict=False):
                    if _is_path_of_the_repository(given, held):
                        found.add(parameter)
                for keyword in node.keywords:
                    if keyword.arg and _is_path_of_the_repository(keyword.value, held):
                        found.add(keyword.arg)
        if found == held:
            return held
        held = found


def _relative_to_here(node: ast.AST) -> bool:
    """A path the walk takes from wherever the suite runs, which is the repository:
    `Path("docs")`, `Path()`, `Path.cwd()`."""
    for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr == "cwd":
            return True
        if (isinstance(func, ast.Name) and func.id == "Path") or (
                isinstance(func, ast.Attribute) and func.attr == "Path"):
            first = call.args[0] if call.args else None
            if first is None or (isinstance(first, ast.Constant) and isinstance(first.value, str)
                                 and not first.value.startswith(("/", "~"))):
                return True
    return False


def _listing(argv: list[ast.expr]) -> tuple[str, str] | None:
    """What a command's words list, and why that is refused, if it is."""
    words = [w.value if isinstance(w, ast.Constant) else None for w in argv]
    if "ps" in words[1:3]:
        call, what = "ps", "container"
    elif any(words[i:i + 2] == ["volume", "ls"] for i in range(1, 3)):
        call, what = "volume ls", "volume"
    else:
        return None
    filters = [argv[i + 1] for i, word in enumerate(words[:-1]) if word == "--filter"]
    filters += [w for w in argv if isinstance(w, ast.Constant) and isinstance(w.value, str)
                and w.value.startswith("--filter=")]
    if not filters:
        return call, f"lists every {what} on the machine"
    if any(not any(isinstance(n, (ast.Name, ast.Attribute, ast.Call)) for n in ast.walk(f))
           for f in filters):
        return call, f"lists {what}s by a name every Scan Run shares"
    return None


def banned(path: Path) -> list[tuple[int, str, str]]:
    """Each refused call in one test file: its line, its name on the list, and why."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    held = _of_the_repository(tree)
    found: list[tuple[int, str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            listing = _listing(node.elts)
            if listing:
                found.append((node.lineno, listing[0], listing[1]))
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name == "gettempdir":
            found.append((node.lineno, "gettempdir", "reads the machine's temporary folder"))
        elif isinstance(func, ast.Attribute) and name in WALKS and (
                _is_path_of_the_repository(func.value, held) or _relative_to_here(func.value)):
            found.append((node.lineno, name, "walks a folder of the repository"))
        elif name in STARTS and node.args:
            first = node.args[0]
            words = first.elts if isinstance(first, (ast.List, ast.Tuple)) else [first]
            word = words[0] if words else None
            if isinstance(word, ast.Constant) and isinstance(word.value, str) and (
                    word.value.split()[:1] == ["valvur"]):
                found.append((node.lineno, "valvur", "starts `valvur` by its bare name"))
    return sorted(found)


def call_faults(root: Path) -> list[str]:
    """The refused calls of every file under `tests/`, less the exceptions; and what is
    wrong with the exceptions themselves."""
    tests = root / "tests"
    listed = tomllib.loads((tests / "suites.toml").read_text(encoding="utf-8"))
    found, allowed, used = [], set(), set()
    for entry in listed.get("allowed", []):
        key = (str(entry.get("file", "")), str(entry.get("call", "")))
        if len(str(entry.get("reason", "")).split()) < 4:
            found.append(f"tests/suites.toml: the exception for {key[1]} in {key[0]} "
                         "gives no reason")
        allowed.add(key)
    for path in sorted(tests.glob("*.py")):
        for line, call, why in banned(path):
            if (path.name, call) in allowed:
                used.add((path.name, call))
            else:
                found.append(f"tests/{path.name}:{line}: {why} ({call})")
    found += [f"tests/suites.toml: the exception for {call} in {name} is used by nothing"
              for name, call in sorted(allowed - used)]
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO,
                        help="the tree whose tests/ folder is checked (this repository)")
    args = parser.parse_args(argv)
    found = faults(args.root)
    if found != ["tests/suites.toml: not there"]:
        found += call_faults(args.root)
    for line in found:
        print(line)
    if found:
        print(f"check_tests: {len(found)} fault(s) under tests/", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
