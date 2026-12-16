"""Command line interface."""

from __future__ import annotations

import itertools
import json
import os
import sys
from pathlib import Path
from typing import Annotated

import anthropic
import typer
from dotenv import dotenv_values, find_dotenv

from .analyze import DEFAULT_MODEL, analyze
from .enrich import build_sources, enrich
from .extract import decode_email, extract_iocs
from .kql import build_query, huntable
from .models import IOC
from .report import build_report

app = typer.Typer(
    help="Extract, enrich and triage IOCs from phishing emails and logs.",
    no_args_is_help=True,
    add_completion=False,
)

InputArg = Annotated[str, typer.Argument(help="Text, log or .eml file. Use - for stdin.")]
IgnoreOpt = Annotated[
    list[str] | None,
    typer.Option("--ignore", help="Own domain or IP to leave out. Repeatable."),
]


def _note(message: str) -> None:
    typer.echo(message, err=True)


def _load_env() -> dict[str, str]:
    """Merge .env with the environment, which wins. Empty values count as unset."""
    file_values = dotenv_values(find_dotenv(usecwd=True))
    merged = {k: v for k, v in file_values.items() if v}
    merged.update({k: v for k, v in os.environ.items() if v})
    return merged


def _read(source: str) -> str:
    try:
        raw = sys.stdin.buffer.read() if source == "-" else Path(source).read_bytes()
    except OSError as error:
        _note(f"Cannot read {source}: {error.strerror}")
        raise typer.Exit(2) from error
    if source.lower().endswith(".eml"):
        return decode_email(raw)
    return raw.decode("utf-8", "replace")


def _write(path: Path, content: str) -> None:
    try:
        path.write_text(content, encoding="utf-8")
    except OSError as error:
        _note(f"Cannot write {path}: {error.strerror}")
        raise typer.Exit(2) from error
    _note(f"Wrote {path}")


def _extract_or_exit(source: str, ignore: list[str] | None) -> list[IOC]:
    iocs = extract_iocs(_read(source), ignore or ())
    if not iocs:
        _note("No IOCs found.")
        raise typer.Exit(0)
    return iocs


@app.command()
def extract(
    source: InputArg,
    ignore: IgnoreOpt = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List the IOCs in a file. Works offline and needs no keys."""
    iocs = _extract_or_exit(source, ignore)
    if as_json:
        typer.echo(json.dumps([{"type": i.type.value, "value": i.value} for i in iocs], indent=2))
    else:
        for ioc in iocs:
            typer.echo(f"{ioc.type.value}\t{ioc.value}")


@app.command("analyze")
def analyze_command(
    source: InputArg,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Report file. Default: stdout.")
    ] = None,
    kql_out: Annotated[
        Path | None, typer.Option("--kql-out", help="Also write the hunting query to a file.")
    ] = None,
    ignore: IgnoreOpt = None,
    no_ai: Annotated[
        bool, typer.Option("--no-ai", help="Use rule-based verdicts, do not call Claude.")
    ] = False,
    no_context: Annotated[
        bool, typer.Option("--no-context", help="Do not send text snippets to Claude.")
    ] = False,
    lookback: Annotated[int, typer.Option(min=1, max=365, help="Days the query covers.")] = 14,
) -> None:
    """Enrich and triage the IOCs in a file, then write a SOC report."""
    env = _load_env()
    iocs = _extract_or_exit(source, ignore)
    _note(f"Found {len(iocs)} IOCs. Looking them up...")
    position = itertools.count(1)
    enriched = enrich(
        iocs,
        build_sources(env),
        lambda ioc: _note(f"  {next(position)}/{len(iocs)} {ioc.type.value}"),
    )

    client = None
    if not no_ai:
        _note("Asking Claude for verdicts...")
        # With no key, the SDK looks for an `ant auth login` profile itself.
        client = anthropic.Anthropic(api_key=env.get("ANTHROPIC_API_KEY"))
    items, warnings = analyze(
        enriched, client, env.get("IOC_TRIAGE_MODEL", DEFAULT_MODEL), not no_context
    )
    for warning in warnings:
        _note(f"Warning: {warning}")

    name = "stdin" if source == "-" else Path(source).name
    report = build_report(items, name, warnings, lookback)
    if output:
        _write(output, report)
    else:
        typer.echo(report)
    if kql_out:
        query = build_query(huntable(items), lookback)
        if query:
            _write(kql_out, query + "\n")
        else:
            _note("No query written: nothing to hunt for.")


if __name__ == "__main__":
    app()
