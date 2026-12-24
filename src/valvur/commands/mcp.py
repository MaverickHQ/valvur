"""`valvur mcp`: the MCP server over stdio, the one `valvur-mcp` runs, under the name
the MCP Registry can start. For an MCP client, not a person."""

from __future__ import annotations

import argparse

NAMES = ("mcp",)
#: For an MCP client, not a person, so the usage line does not list it.
UNLISTED = ("mcp",)


def register(subparsers) -> None:
    subparsers.add_parser(
        "mcp",
        help="The MCP server over stdio, as `valvur-mcp`: what an MCP client starts, "
        "not run by hand",
        description="The MCP server over stdio, the one `valvur-mcp` starts. The official "
        "MCP Registry runs a package's CLI, `uvx valvur==<version> mcp`; the configuration "
        "`valvur init` writes names `valvur-mcp`. It takes no arguments: profiles and "
        "workspaces are the tools' arguments.",
    )


def run(args: argparse.Namespace, runner=None) -> int:
    """Serve until the client closes the stream."""
    # deferred: startup; each command loads only what it runs.
    from ..mcp import server

    return server.main([])
