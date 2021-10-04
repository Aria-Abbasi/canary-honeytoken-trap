"""Decoy artifact correctness: real PDF, DOCX, SQLite and dotenv files."""

from __future__ import annotations

import io
import json
import re
import sqlite3
import zipfile
from pathlib import Path
from xml.etree import ElementTree

import pytest

from canary.errors import UnknownArtifactKind
from canary.generators.artifacts import ARTIFACT_SPECS, build_artifact
from canary.generators.tokens import InvalidToken
from canary.runtime import CanaryRuntime

DOTENV_LINE = re.compile(r"^([A-Z_][A-Z0-9_]*)=(.*)$", re.MULTILINE)


def make_artifact(runtime: CanaryRuntime, kind: str, label: str = ""):
    effective_label = label or f"{kind} decoy"
    token = runtime.tokens.mint(kind=kind, label=effective_label).value
    return token, build_artifact(
        kind=kind,
        token=token,
        beacon_base_url=runtime.settings.public_base_url,
        label=effective_label,
    )


def test_env_decoy_parses_like_a_dotenv_file(runtime: CanaryRuntime) -> None:
    token, artifact = make_artifact(runtime, "env", "billing worker")
    text = artifact.content.decode("utf-8")
    entries = dict(DOTENV_LINE.findall(text))
    assert entries["CANARY_TOKEN"] == token
    assert entries["AWS_ACCESS_KEY_ID"].startswith("AKIA")
    assert re.match(r"AKIA[A-Z2-7]{16}$", entries["AWS_ACCESS_KEY_ID"])
    assert entries["DATABASE_URL"].startswith("postgresql://billing_worker:")
    assert "STRIPE_SECRET_KEY" in entries
    assert len(entries) >= 10
    comments = [line for line in text.splitlines() if line.startswith("#")]
    assert any("/t/" in line and "Rotation notice" in line for line in comments)


def test_credentials_json_carries_the_token_in_the_session_field(runtime: CanaryRuntime) -> None:
    token, artifact = make_artifact(runtime, "credentials")
    payload = json.loads(artifact.content)
    assert payload["SessionToken"] == token
    assert payload["AccessKeyId"].startswith("AKIA")
    assert len(payload["SecretAccessKey"]) == 40
    assert payload["RotationContact"].startswith(runtime.settings.public_base_url)
    assert artifact.media_type == "application/json"


def test_pdf_is_structurally_valid_and_references_the_beacon(runtime: CanaryRuntime) -> None:
    token, artifact = make_artifact(runtime, "pdf", "Vendor statement")
    content = artifact.content
    assert content.startswith(b"%PDF-1.7")
    assert content.rstrip().endswith(b"%%EOF")
    text = content.decode("latin-1")
    beacon = f"{runtime.settings.public_base_url}/b/{token}.gif"
    assert f"/b/{token}.gif" in text
    assert "/Subtype /Link" in text
    assert "/OpenAction" in text
    assert "/Type /Page" in text
    assert "/Subtype /Image" in text
    assert text.count(beacon) >= 1

    xref_index = text.rindex("\nxref\n") + 1
    lines = text[xref_index:].splitlines()
    size = int(lines[1].split()[1])
    entries = lines[3 : 3 + size - 1]
    assert size == 9
    assert len(entries) == 8
    for number, entry in enumerate(entries, start=1):
        offset = int(entry[:10])
        marker = f"{number} 0 obj".encode("ascii")
        assert content[offset : offset + len(marker)] == marker


def test_pdf_escapes_parentheses_in_the_label(runtime: CanaryRuntime) -> None:
    token, artifact = make_artifact(runtime, "pdf", "Statement (final) draft")
    text = artifact.content.decode("latin-1")
    assert "(final)" not in text
    assert "Statement \\(final\\) draft" in text
    assert f"/b/{token}.gif" in text


def test_docx_is_a_valid_ooxml_package(runtime: CanaryRuntime) -> None:
    token, artifact = make_artifact(runtime, "docx", "Vendor agreement")
    with zipfile.ZipFile(io.BytesIO(artifact.content)) as archive:
        assert archive.testzip() is None
        names = set(archive.namelist())
        assert {
            "[Content_Types].xml",
            "_rels/.rels",
            "word/document.xml",
            "word/_rels/document.xml.rels",
            "docProps/core.xml",
            "docProps/app.xml",
        } <= names
        relationships = archive.read("word/_rels/document.xml.rels").decode("utf-8")
        document = archive.read("word/document.xml").decode("utf-8")
        content_types = archive.read("[Content_Types].xml").decode("utf-8")
        for part in ("word/document.xml", "docProps/core.xml", "word/_rels/document.xml.rels"):
            if part != "word/_rels/document.xml.rels":
                assert part in content_types
        assert 'TargetMode="External"' in relationships
        assert f"/t/{token}" in relationships
        assert "w:hyperlink" in document
        assert token in document
        ElementTree.fromstring(document)
        ElementTree.fromstring(relationships)
        ElementTree.fromstring(content_types)


def test_docx_bytes_are_deterministic(runtime: CanaryRuntime) -> None:
    token, first = make_artifact(runtime, "docx")
    second = build_artifact(
        kind="docx",
        token=token,
        beacon_base_url=runtime.settings.public_base_url,
        label="docx decoy",
    )
    assert first.content == second.content


def test_sqlite_decoy_opens_and_exposes_the_token(runtime: CanaryRuntime, tmp_path: Path) -> None:
    token, artifact = make_artifact(runtime, "sqlite")
    target = tmp_path / "decoy.sqlite"
    target.write_bytes(artifact.content)
    connection = sqlite3.connect(target)
    try:
        secrets = [
            row[0]
            for row in connection.execute("SELECT secret FROM api_keys").fetchall()
        ]
        assert token in secrets
        assert connection.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 48
        assert connection.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 12
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        view_sql = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'view' AND name = 'triggers'"
        ).fetchone()[0]
        assert "Rotation contact" in view_sql
        assert f"/t/{token}" in view_sql
        plans = {row[0] for row in connection.execute("SELECT DISTINCT plan FROM customers")}
        assert plans <= {"starter", "growth", "scale", "enterprise"}
    finally:
        connection.close()


@pytest.mark.parametrize("kind", sorted(ARTIFACT_SPECS))
def test_every_artifact_kind_has_real_content(runtime: CanaryRuntime, kind: str) -> None:
    token, artifact = make_artifact(runtime, kind)
    filename, media_type = ARTIFACT_SPECS[kind]
    assert artifact.kind == kind
    assert artifact.filename == filename
    assert artifact.media_type == media_type
    assert artifact.size_bytes == len(artifact.content)
    assert artifact.size_bytes > 200
    assert artifact.as_base64()


def test_unknown_artifact_kind_is_rejected(runtime: CanaryRuntime) -> None:
    token = runtime.tokens.mint(kind="env", label="kind check").value
    with pytest.raises(UnknownArtifactKind):
        build_artifact(kind="binary", token=token, beacon_base_url=runtime.settings.public_base_url)


def test_artifact_rejects_invalid_token(runtime: CanaryRuntime) -> None:
    with pytest.raises(InvalidToken):
        build_artifact(
            kind="env",
            token="cnry_zzzzzzzz_" + "A" * 26,
            beacon_base_url=runtime.settings.public_base_url,
        )
