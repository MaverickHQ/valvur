"""`cli.main` is a table (28.4.2, A3), and each command is a module (04, D83g).

`main()` was 292 lines: nine parsers built inline, then an `if args.command ==`
chain, and the only way to find `doctor`'s behaviour was to read past `update`'s.
28.4.2 made it a table of functions in one file of 869 lines. Since 04 each command
is a module under `valvur/commands/` with `register(subparsers)`, called once, and
`run(args, runner=None)`; `cli.COMMANDS` maps each printed name to its module, in
the order `--help` prints; and `main` is the two lines that parse and dispatch.
`tests/test_cli_help_golden.py` holds the text of `--help` byte for byte.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path
from types import ModuleType

from tracked import files

from valvur import cli

REPO = Path(__file__).resolve().parents[1]

#: The module each printed name is served by. `read` serves three.
MODULE = {"findings": "read", "explain": "read", "status": "read"}


def _subcommands() -> set[str]:
    parser = cli.build_parser()
    [action] = [a for a in parser._actions if hasattr(a, "choices") and a.choices
                and not isinstance(a.choices, list | tuple)]
    return set(action.choices)


def test_every_printed_name_has_exactly_one_entry_and_no_entry_lacks_a_command():
    assert set(cli.COMMANDS) == _subcommands()
    assert all(isinstance(command, ModuleType) for command in cli.COMMANDS.values())


def test_every_command_is_registered_from_its_own_module(monkeypatch):
    for name, module in cli.COMMANDS.items():
        assert isinstance(module, ModuleType), f"{name} is still a function in cli"
        assert module.__name__ == f"valvur.commands.{MODULE.get(name, name)}", name
        assert name in module.NAMES
        assert list(inspect.signature(module.run).parameters) == ["args", "runner"]
        assert inspect.signature(module.run).parameters["runner"].default is None
        assert list(inspect.signature(module.register).parameters) == ["subparsers"]

    # Each module is registered once, however many names it serves.
    calls: list[str] = []
    for module in cli.MODULES:
        real = module.register

        def counted(subparsers, real=real, name=module.__name__):
            calls.append(name)
            return real(subparsers)

        monkeypatch.setattr(module, "register", counted)
    cli.build_parser()
    assert calls == [module.__name__ for module in cli.MODULES]


def test_no_command_imports_the_entry_module():
    modules = files(REPO, "src/valvur/commands", "*.py")
    assert modules, "no command is a module yet"
    for path in modules:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                named = [node.module or "", *(alias.name for alias in node.names)]
            elif isinstance(node, ast.Import):
                named = [alias.name for alias in node.names]
            else:
                continue
            assert not any(name.split(".")[-1] == "cli" for name in named), (
                f"{path.name}:{node.lineno} imports the entry module")


def test_the_entry_module_holds_the_table_and_no_commands_logic():
    source = Path(cli.__file__).read_text(encoding="utf-8")
    defined = [node.name for node in ast.parse(source).body
               if isinstance(node, ast.FunctionDef)]
    assert not [name for name in defined if name.startswith("_cmd_")]
    # One parser, built once; each command adds its own, and `--version` is the entry's.
    assert source.count("ArgumentParser(") == 1
    assert "add_parser(" not in source
    assert source.count("add_argument(") == 1 and '"--version"' in source
    # The table: each module once, in the order `--help` prints, under each of its names.
    assert [module.__name__.rsplit(".", 1)[1] for module in cli.MODULES] == [
        "scan", "update", "read", "doctor", "gate", "cache", "suppress", "init", "check",
        "mcp"]
    assert list(cli.COMMANDS) == [name for module in cli.MODULES for name in module.NAMES]
    assert all(cli.COMMANDS[name] is module
               for module in cli.MODULES for name in module.NAMES)


def test_cli_holds_no_function_that_nothing_in_the_package_calls():
    """Five one-line wrappers stayed in `cli` after the commands stopped calling them
    (D83h); only tests reached them, so a test could patch one and change nothing."""
    used: set[str] = set()
    for path in files(REPO, "src/valvur", "**/*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Name):
                used.add(node.id)
            elif isinstance(node, ast.Attribute):
                used.add(node.attr)
    defined = [node.name for node in ast.parse(
        Path(cli.__file__).read_text(encoding="utf-8")).body
        if isinstance(node, ast.FunctionDef)]

    assert [name for name in defined if name not in used] == []
    assert defined == ["build_parser", "main"]


def test_main_only_parses_and_dispatches():
    source = inspect.getsource(cli.main)
    body = [line for line in source.splitlines()[1:]
            if line.strip() and not line.strip().startswith("#")]
    assert len(body) == 2, source
    assert "build_parser()" in body[0] and "COMMANDS[args.command]" in body[1]
