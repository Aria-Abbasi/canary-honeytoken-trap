"""Decoy artifact builders.

Every artifact is a real, openable file that embeds the beacon URL:

* env          - dotenv style file with cloud, Stripe and database credentials
* credentials  - JSON credential bundle whose session token is the honeytoken
* pdf          - hand written PDF 1.7 document with a link annotation and an
                 /OpenAction URI that points at the beacon
* docx         - minimal OOXML package with an external hyperlink relationship
* sqlite       - SQLite database with realistic tables and the token in a row

Artifacts are deterministic for a given token so tests can compare bytes, and
the synthetic credential material is derived from the token with SHA-256 rather
than being random or copied from a real account.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from ..errors import UnknownArtifactKind
from .tokens import parse_token

ARTIFACT_SPECS: dict[str, tuple[str, str]] = {
    "env": ("production.env", "text/plain; charset=utf-8"),
    "credentials": ("credentials.json", "application/json"),
    "pdf": ("quarterly-statement.pdf", "application/pdf"),
    "docx": (
        "vendor-agreement.docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    "sqlite": ("billing-prod.sqlite", "application/vnd.sqlite3"),
}

_UPPER_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_LOWER_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
_MIXED_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_PDF_DATE = "D:20210930090000Z"
_ZIP_TIMESTAMP = (2021, 9, 14, 8, 0, 0)
_SQLITE_BASE_DATE = date(2021, 9, 1)

FIRST_NAMES = (
    "Maya", "Owen", "Priya", "Diego", "Nadia", "Elliot", "Sofia", "Hugo", "Amara", "Ruth",
    "Tomas", "Lena", "Kofi", "Ingrid", "Rafael", "Yara", "Marcus", "Chloe", "Anil", "Greta",
)
LAST_NAMES = (
    "Whitaker", "Okafor", "Lindqvist", "Moreau", "Haddad", "Sato", "Novak", "Duarte",
    "Bergstrom", "Kowalski", "Ferrer", "Nakamura", "Ibrahim", "Petrov", "Alvarez", "Fischer",
)
PLANS = (("starter", 2900), ("growth", 9900), ("scale", 29900), ("enterprise", 89900))


@dataclass(frozen=True)
class Artifact:
    """A generated decoy file ready to be written to disk or served as base64."""

    kind: str
    filename: str
    media_type: str
    content: bytes
    label: str = ""

    @property
    def size_bytes(self) -> int:
        return len(self.content)

    def as_base64(self) -> str:
        return base64.b64encode(self.content).decode("ascii")


def beacon_url(base_url: str, token: str, channel: str = "t") -> str:
    """Return the beacon or acknowledgement URL embedded in an artifact."""
    base = base_url.rstrip("/")
    if channel == "gif":
        return f"{base}/b/{token}.gif"
    if channel == "png":
        return f"{base}/b/{token}.png"
    return f"{base}/t/{token}"


def _derived(material: str, length: int, alphabet: str) -> str:
    """Derive deterministic credential material from a seed string."""
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    characters: list[str] = []
    counter = 0
    while len(characters) < length:
        block = hashlib.sha256(digest + counter.to_bytes(4, "big")).digest()
        for byte in block:
            characters.append(alphabet[byte % len(alphabet)])
            if len(characters) == length:
                break
        counter += 1
    return "".join(characters)


def _credential_material(token: str) -> dict[str, str]:
    return {
        "access_key_id": "AKIA" + _derived(f"{token}:access", 16, _UPPER_ALNUM),
        "secret_access_key": _derived(f"{token}:secret", 40, _MIXED_ALNUM),
        "stripe_secret": "sk_live_" + _derived(f"{token}:stripe", 24, _LOWER_ALNUM),
        "stripe_webhook": "whsec_" + _derived(f"{token}:webhook", 32, _LOWER_ALNUM),
        "database_password": _derived(f"{token}:database", 24, _LOWER_ALNUM),
        "sentry_key": _derived(f"{token}:sentry", 32, _LOWER_ALNUM),
    }


def _build_env(token: str, base_url: str, label: str) -> bytes:
    material = _credential_material(token)
    notice = beacon_url(base_url, token)
    lines = [
        "# Billing worker runtime environment, injected by the secrets controller.",
        f"# Rotation notice: report unexpected reads to {notice}",
        "# Any copy outside the deployment pipeline must be treated as burned keys.",
        "APP_ENV=production",
        "APP_NAME=billing-worker",
        f"AWS_ACCESS_KEY_ID={material['access_key_id']}",
        f"AWS_SECRET_ACCESS_KEY={material['secret_access_key']}",
        "AWS_DEFAULT_REGION=us-east-1",
        f"STRIPE_SECRET_KEY={material['stripe_secret']}",
        f"STRIPE_WEBHOOK_SECRET={material['stripe_webhook']}",
        f"DATABASE_URL=postgresql://billing_worker:{material['database_password']}"
        "@billing-db.internal:5432/billing",
        "REDIS_URL=redis://cache.internal:6379/0",
        f"SENTRY_DSN=https://{material['sentry_key']}@sentry.internal/42",
        "LOG_LEVEL=info",
        f"CANARY_TOKEN={token}",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def _build_credentials(token: str, base_url: str, label: str) -> bytes:
    material = _credential_material(token)
    payload = {
        "Version": 1,
        "AccessKeyId": material["access_key_id"],
        "SecretAccessKey": material["secret_access_key"],
        "SessionToken": token,
        "TokenType": "Bearer",
        "Expiration": "2021-12-31T23:59:59Z",
        "Region": "us-east-1",
        "Issuer": "sts.internal.example",
        "RotationContact": beacon_url(base_url, token),
        "Notes": "Generated by the identity broker for the billing service account.",
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


def _pdf_escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _pdf_string(text: str) -> bytes:
    return f"({_pdf_escape(text)})".encode("latin-1", "replace")


def _pdf_text_block(size: int, x: int, y: int, text: str) -> str:
    return "\n".join(
        [
            "BT",
            f"/F1 {size} Tf",
            "0.12 0.14 0.18 rg",
            f"{x} {y} Td",
            f"({_pdf_escape(text)}) Tj",
            "ET",
        ]
    )


def _build_pdf(token: str, base_url: str, label: str) -> bytes:
    image_url = beacon_url(base_url, token, "gif")
    token_url = beacon_url(base_url, token)
    title = (label.strip() or "Quarterly Vendor Statement")[:90]
    text_blocks = [
        _pdf_text_block(20, 72, 744, title),
        _pdf_text_block(10, 72, 714, "Account ACME-4417   Period 2021-Q3   Issued 2021-09-30"),
        _pdf_text_block(11, 72, 676, "Balance due: 18420.00 USD   Due date: 2021-10-15"),
        _pdf_text_block(11, 72, 654, "Remit to: Acme Billing Operations, 4100 Harbor Way, Seattle WA"),
        _pdf_text_block(9, 72, 548, f"Verification endpoint: {image_url}"),
        _pdf_text_block(9, 72, 534, f"Document reference: {token}"),
        _pdf_text_block(
            9, 72, 520, "Automated readers must resolve the verification endpoint before posting."
        ),
    ]
    content_stream = (
        "\n".join(
            [
                "q",
                "0.94 0.96 0.98 rg",
                "0 760 612 32 re f",
                "Q",
                *text_blocks,
                "q",
                "32 0 0 32 72 584 cm",
                "/Im1 Do",
                "Q",
            ]
        )
        + "\n"
    ).encode("latin-1", "replace")

    objects: list[bytes] = []

    def reserve() -> int:
        number = len(objects) + 1
        objects.append(b"")
        return number

    content_number = reserve()
    objects[content_number - 1] = (
        f"<< /Length {len(content_stream)} >>\nstream\n".encode("ascii")
        + content_stream
        + b"endstream"
    )
    font_number = reserve()
    objects[font_number - 1] = (
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    )
    image_number = reserve()
    image_pixels = bytes([0xD9, 0x2F, 0x2F])
    objects[image_number - 1] = (
        b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB "
        b"/BitsPerComponent 8 /Length 3 >>\nstream\n"
        + image_pixels
        + b"\nendstream"
    )
    annotation_number = reserve()
    objects[annotation_number - 1] = (
        b"<< /Type /Annot /Subtype /Link /Rect [72 512 470 560] /Border [0 0 0] "
        b"/A << /S /URI /URI "
        + _pdf_string(token_url)
        + b" >> >>"
    )
    page_number = reserve()
    pages_number = page_number + 1
    objects[page_number - 1] = (
        b"<< /Type /Page /Parent "
        + str(pages_number).encode()
        + b" 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 "
        + str(font_number).encode()
        + b" 0 R >> /XObject << /Im1 "
        + str(image_number).encode()
        + b" 0 R >> >> /Contents "
        + str(content_number).encode()
        + b" 0 R /Annots ["
        + str(annotation_number).encode()
        + b" 0 R] >>"
    )
    pages_number = reserve()
    objects[pages_number - 1] = (
        b"<< /Type /Pages /Kids [" + str(page_number).encode() + b" 0 R] /Count 1 >>"
    )
    catalog_number = reserve()
    objects[catalog_number - 1] = (
        b"<< /Type /Catalog /Pages "
        + str(pages_number).encode()
        + b" 0 R /OpenAction << /S /URI /URI "
        + _pdf_string(image_url)
        + b" >> /Lang (en-US) /PageMode /UseNone >>"
    )
    info_number = reserve()
    objects[info_number - 1] = (
        b"<< /Title "
        + _pdf_string(title)
        + b" /Author (Acme Billing Operations) /Creator (Canary Statement Service) "
        b"/Producer (Canary PDF 1.7 writer) /CreationDate ("
        + _PDF_DATE.encode("ascii")
        + b") >>"
    )

    document_id = hashlib.sha256(token.encode("utf-8")).hexdigest()
    output = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    object_offsets: list[int] = []
    for index, body in enumerate(objects, start=1):
        object_offsets.append(len(output))
        output += f"{index} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_offset = len(output)
    output += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    output += b"0000000000 65535 f \n"
    for offset in object_offsets:
        output += f"{offset:010d} 00000 n \n".encode("ascii")
    output += (
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_number} 0 R "
        f"/Info {info_number} 0 R /ID [<{document_id}><{document_id}>] >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n"
    ).encode("ascii")
    return bytes(output)


_DOCX_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml"
    ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/docProps/core.xml"
    ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml"
    ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>
"""

_DOCX_ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties"
    Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties"
    Target="docProps/app.xml"/>
</Relationships>
"""

_DOCX_APP = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <Application>Acme Contract Workspace</Application>
  <Company>Acme Holdings</Company>
  <AppVersion>16.0000</AppVersion>
</Properties>
"""


def _build_docx(token: str, base_url: str, label: str) -> bytes:
    title = xml_escape(label.strip() or "Vendor Services Agreement")
    token_url = xml_escape(beacon_url(base_url, token))
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<w:body>"
        "<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>" + title + "</w:t></w:r></w:p>"
        "<w:p><w:r><w:t>Counterparty copy. Execution status: pending countersignature.</w:t></w:r></w:p>"
        "<w:p><w:r><w:t>Document reference: " + token + "</w:t></w:r></w:p>"
        "<w:p><w:r><w:t>Contract value: 184200.00 USD over twelve months.</w:t></w:r></w:p>"
        '<w:p><w:hyperlink r:id="rId1"><w:r><w:rPr><w:u w:val="single"/></w:rPr>'
        "<w:t>Open the countersigned copy</w:t></w:r></w:hyperlink></w:p>"
        '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" '
        'w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>'
        "</w:body></w:document>"
    )
    relationships = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
        'Target="' + token_url + '" TargetMode="External"/>'
        "</Relationships>"
    )
    core = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        "<dc:title>" + title + "</dc:title>"
        "<dc:creator>Acme Contract Workspace</dc:creator>"
        "<cp:lastModifiedBy>Legal Operations</cp:lastModifiedBy>"
        '<dcterms:created xsi:type="dcterms:W3CDTF">2021-09-14T08:00:00Z</dcterms:created>'
        '<dcterms:modified xsi:type="dcterms:W3CDTF">2021-09-14T08:00:00Z</dcterms:modified>'
        "</cp:coreProperties>"
    )
    parts = [
        ("[Content_Types].xml", _DOCX_CONTENT_TYPES),
        ("_rels/.rels", _DOCX_ROOT_RELS),
        ("word/document.xml", document),
        ("word/_rels/document.xml.rels", relationships),
        ("docProps/core.xml", core),
        ("docProps/app.xml", _DOCX_APP),
    ]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in parts:
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, content.encode("utf-8"))
    return buffer.getvalue()


_SQLITE_SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE customers (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    plan TEXT NOT NULL,
    mrr_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE subscriptions (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    status TEXT NOT NULL,
    seats INTEGER NOT NULL,
    renews_on TEXT NOT NULL
);
CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    label TEXT NOT NULL,
    secret TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);
CREATE VIEW triggers AS
-- Rotation contact: {beacon}
SELECT k.id AS key_id, k.label AS key_label, c.email AS owner_email
FROM api_keys k
JOIN customers c ON c.id = k.customer_id
WHERE k.last_used_at IS NULL;
"""


def _build_sqlite(token: str, base_url: str, label: str) -> bytes:
    seed = int.from_bytes(hashlib.sha256(f"{token}|sqlite".encode()).digest()[:8], "big")
    rng = random.Random(seed)
    beacon = beacon_url(base_url, token).replace("'", "''")
    schema = _SQLITE_SCHEMA.format(beacon=beacon)
    with tempfile.TemporaryDirectory(prefix="canary-decoy-") as directory:
        path = Path(directory) / "billing-prod.sqlite"
        connection = sqlite3.connect(str(path))
        try:
            connection.executescript(schema)
            for index in range(48):
                first = rng.choice(FIRST_NAMES)
                last = rng.choice(LAST_NAMES)
                plan, mrr = rng.choice(PLANS)
                email = f"{first.lower()}.{last.lower()}{index:02d}@example-customer.net"
                created = (_SQLITE_BASE_DATE - timedelta(days=rng.randrange(30, 900))).isoformat()
                connection.execute(
                    "INSERT INTO customers (id, email, full_name, plan, mrr_cents, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (index + 1, email, f"{first} {last}", plan, mrr, created),
                )
                status = rng.choice(("active", "active", "active", "past_due", "canceled"))
                renews = (_SQLITE_BASE_DATE + timedelta(days=rng.randrange(1, 300))).isoformat()
                connection.execute(
                    "INSERT INTO subscriptions (customer_id, status, seats, renews_on) "
                    "VALUES (?, ?, ?, ?)",
                    (index + 1, status, rng.randrange(3, 240), renews),
                )
            key_labels = ("billing-sync-prod", "reporting-readonly", "stripe-bridge", "warehouse-loader")
            for index, key_label in enumerate(key_labels):
                secret = token if index == 0 else "sk_live_" + _derived(
                    f"{token}:sqlite-key:{index}", 24, _LOWER_ALNUM
                )
                customer_id = rng.randrange(1, 49)
                created = (_SQLITE_BASE_DATE - timedelta(days=rng.randrange(5, 400))).isoformat()
                last_used = (
                    (_SQLITE_BASE_DATE - timedelta(days=rng.randrange(0, 60))).isoformat()
                    if index % 2
                    else None
                )
                connection.execute(
                    "INSERT INTO api_keys (customer_id, label, secret, created_at, last_used_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (customer_id, key_label, secret, created, last_used),
                )
            for _ in range(12):
                occurred = (_SQLITE_BASE_DATE - timedelta(days=rng.randrange(0, 120))).isoformat()
                connection.execute(
                    "INSERT INTO audit_log (actor, action, occurred_at) VALUES (?, ?, ?)",
                    (
                        rng.choice(("svc-billing", "svc-reporting", "ops-console")),
                        rng.choice(("invoice.export", "key.rotate", "plan.change", "customer.read")),
                        occurred,
                    ),
                )
            connection.commit()
        finally:
            connection.close()
        return path.read_bytes()


_BUILDERS = {
    "env": _build_env,
    "credentials": _build_credentials,
    "pdf": _build_pdf,
    "docx": _build_docx,
    "sqlite": _build_sqlite,
}


def build_artifact(
    *,
    kind: str,
    token: str,
    beacon_base_url: str,
    label: str = "",
) -> Artifact:
    """Build a decoy artifact of the requested kind for a valid token."""
    normalised = kind.strip().lower()
    if normalised not in ARTIFACT_SPECS:
        raise UnknownArtifactKind(
            f"unsupported artifact kind {kind!r}; expected one of {', '.join(ARTIFACT_SPECS)}"
        )
    base = beacon_base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise UnknownArtifactKind("beacon_base_url must be an absolute http(s) URL")
    parse_token(token)
    filename, media_type = ARTIFACT_SPECS[normalised]
    content = _BUILDERS[normalised](token, base, label)
    return Artifact(
        kind=normalised,
        filename=filename,
        media_type=media_type,
        content=content,
        label=label.strip(),
    )
