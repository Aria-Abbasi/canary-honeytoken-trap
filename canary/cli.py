"""Command line interface for planting decoys and running the service."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .config import Settings
from .errors import CanaryError
from .generators.artifacts import beacon_url, build_artifact
from .runtime import CanaryRuntime

APP_HELP = (
    "Plant signed honeytokens, inspect captured beacons and run the deception service. "
    "Configuration is read from CANARY_* and SMTP_* environment variables."
)

app = typer.Typer(add_completion=False, no_args_is_help=True, help=APP_HELP)
console = Console()


def _runtime() -> CanaryRuntime:
    return CanaryRuntime.build(Settings.from_env())


def _abort(exc: Exception) -> typer.Exit:
    console.print(f"[bold red]error:[/bold red] {exc}")
    return typer.Exit(code=2)


def _token_table() -> Table:
    table = Table(title="Honeytoken inventory", title_justify="left")
    table.add_column("id", style="bold cyan", no_wrap=True)
    table.add_column("kind")
    table.add_column("label")
    table.add_column("status")
    table.add_column("created")
    table.add_column("expires")
    return table


@app.command()
def plant(
    kind: Annotated[str, typer.Option("--kind", "-k", help="env, credentials, pdf, docx or sqlite")],
    label: Annotated[str, typer.Option("--label", "-l", help="Operator visible label")],
    output: Annotated[
        Path, typer.Option("--out", "-o", help="Directory for the decoy file")
    ] = Path("decoys"),
    ttl_minutes: Annotated[
        int, typer.Option("--ttl-minutes", help="Token lifetime in minutes")
    ] = 10080,
    callback_host: Annotated[
        str | None, typer.Option("--callback-host", help="Host recorded alongside the token")
    ] = None,
    notes: Annotated[str, typer.Option("--notes", help="Free form operator notes")] = "",
) -> None:
    """Mint a token and write the matching decoy artifact to disk."""
    runtime = _runtime()
    try:
        minted = runtime.tokens.mint(
            kind=kind,
            label=label,
            ttl_minutes=ttl_minutes,
            callback_host=callback_host,
            notes=notes,
        )
        artifact = build_artifact(
            kind=minted.kind,
            token=minted.value,
            beacon_base_url=runtime.settings.public_base_url,
            label=label,
        )
        output.mkdir(parents=True, exist_ok=True)
        target = output / artifact.filename
        target.write_bytes(artifact.content)
        target.chmod(0o640)
    except CanaryError as exc:
        raise _abort(exc) from exc
    except OSError as exc:
        raise _abort(exc) from exc

    table = Table(title="Honeytoken planted", title_justify="left", show_header=False)
    table.add_row("token id", minted.token_id)
    table.add_row("token", minted.value)
    table.add_row("artifact", f"{artifact.kind} -> {target}")
    table.add_row("bytes", str(artifact.size_bytes))
    table.add_row("beacon", beacon_url(runtime.settings.public_base_url, minted.value, "gif"))
    table.add_row("expires", minted.record.expires_at or "never")
    console.print(table)


@app.command("list")
def list_tokens(
    kind: Annotated[str | None, typer.Option("--kind", "-k", help="Filter by artifact kind")] = None,
    include_revoked: Annotated[
        bool, typer.Option("--include-revoked/--active-only", help="Include revoked tokens")
    ] = True,
    limit: Annotated[int, typer.Option("--limit", min=1, max=1000)] = 50,
) -> None:
    """List planted tokens, newest first."""
    runtime = _runtime()
    try:
        rows = runtime.tokens.list(kind=kind, include_revoked=include_revoked, limit=limit)
    except CanaryError as exc:
        raise _abort(exc) from exc
    if not rows:
        console.print("No tokens planted yet. Start with: canary plant --kind env --label billing-worker")
        return
    table = _token_table()
    for row in rows:
        table.add_row(
            row.id,
            row.kind,
            row.label,
            runtime.tokens.describe_status(row),
            row.created_at,
            row.expires_at or "never",
        )
    console.print(table)


@app.command()
def revoke(
    token_id: Annotated[str, typer.Argument(help="Eight character token identifier")],
) -> None:
    """Revoke a token; further beacons are recorded as suppressed."""
    runtime = _runtime()
    try:
        record = runtime.tokens.revoke(token_id)
    except CanaryError as exc:
        raise _abort(exc) from exc
    console.print(
        f"Revoked [bold cyan]{record.id}[/bold cyan] ({record.kind}, {record.label}) "
        f"at {record.revoked_at}."
    )


@app.command("rotate-key")
def rotate_key() -> None:
    """Rotate the signing key ring while keeping old tokens verifiable."""
    runtime = _runtime()
    info = runtime.tokens.rotate_key()
    console.print(f"Active signing key is now [bold cyan]{info.key_id}[/bold cyan].")
    console.print("Previously minted tokens continue to verify with their original key.")


@app.command()
def events(
    limit: Annotated[int, typer.Option("--limit", min=1, max=200)] = 20,
) -> None:
    """Show the most recent captured beacons."""
    runtime = _runtime()
    rows = runtime.events.list(limit=limit)
    if not rows:
        console.print("No beacons captured yet.")
        return
    table = Table(title="Recent beacons", title_justify="left")
    table.add_column("id", no_wrap=True)
    table.add_column("received")
    table.add_column("token")
    table.add_column("kind")
    table.add_column("status")
    table.add_column("region")
    table.add_column("peer")
    for row in rows:
        table.add_row(
            str(row.id),
            row.received_at,
            row.token_id or "-",
            row.token_kind or "-",
            row.status if row.status == "active" else f"{row.status} ({row.suppress_reason})",
            row.region,
            row.peer_ip,
        )
    console.print(table)


@app.command()
def serve(
    host: Annotated[str | None, typer.Option("--host", help="Bind address")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Bind port")] = None,
    reload: Annotated[bool, typer.Option("--reload", help="Reload on source changes")] = False,
) -> None:
    """Run the beacon listener, tarpit and dashboard API."""
    import uvicorn

    settings = Settings.from_env()
    resolved_host = host or settings.bind_host
    resolved_port = port or settings.bind_port
    console.print(
        f"Serving canary on [bold]http://{resolved_host}:{resolved_port}[/bold] "
        f"(database={settings.redacted_summary()['database']})"
    )
    uvicorn.run(
        "server.app:create_app",
        factory=True,
        host=resolved_host,
        port=resolved_port,
        reload=reload,
        log_config=None,
    )


def main() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    main()
