"""Run command (eval/exec) command for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    """Common --binary option for commands that target a specific binary."""
    return click.option(
        "-b",
        "--binary",
        "binary_name",
        required=True,
        help="Binary name in the project (use 'list binaries' to see available binaries).",
    )(func)


@click.command()
@binary_option
@click.argument("command")
@click.pass_context
def run_command(
    ctx: click.Context,
    binary_name: str,
    command: str,
) -> None:
    """Execute a Python expression or statement in the Ghidra scripting environment.

    The expression has access to the full Ghidra API (toAddr, createFunction,
    getCurrentProgram, etc.) and runs against the specified binary.

    For expressions, the result value is returned. For statements (e.g.
    assignments), stdout/stderr and any errors are captured.
    """

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

    async def run():
        async with client:
            result = await client.run_command(binary_name, command)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async

        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
