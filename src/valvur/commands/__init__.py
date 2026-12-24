"""The commands, one module each (04, D83g).

A module has `NAMES`, the names it is printed under; `register(subparsers)`, which
adds its parser or parsers and is called once; and `run(args, runner=None)`, which
returns the exit status. `UNLISTED`, where it has one, holds the names that parse but
are not in the usage line. `valvur.cli` holds the table of them, in the order
`--help` prints, and nothing of any command. What two commands share is in
`_shared`; a command never imports `valvur.cli`.
"""
