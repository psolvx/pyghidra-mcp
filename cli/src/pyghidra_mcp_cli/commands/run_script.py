"""Run script command for pyghidra-mcp CLI."""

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
@click.argument("script_path")
@click.option("--args", "script_args", multiple=True, help="Arguments to pass to the script.")
@click.pass_context
def run_script(
    ctx: click.Context,
    binary_name: str,
    script_path: str,
    script_args: tuple[str, ...],
) -> None:
    """Run a Python script in the Ghidra scripting environment.

    The script has access to the full Ghidra API (toAddr, createFunction,
    getCurrentProgram, etc.) and runs against the specified binary.

    Results including stdout, stderr, and any errors are returned.
    """

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

    async def run():
        async with client:
            result = await client.run_script(
                binary_name,
                script_path,
                script_args=list(script_args) if script_args else None,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async

        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
