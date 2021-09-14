"""Environment driven configuration for the platform.

Settings are parsed explicitly so that every failure names the exact environment
variable an operator must fix, then validated by a frozen pydantic model. All
defaults are safe for a single-host deployment; production should override the
database URL, admin token and public base URL.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import ConfigError

BOOL_TRUE = frozenset({"1", "true", "yes", "on"})
BOOL_FALSE = frozenset({"0", "false", "no", "off"})
LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
SQLITE_PREFIX = "sqlite:///"
POSTGRES_SCHEMES = frozenset({"postgresql", "postgres"})

ENV_ALIASES: dict[str, str] = {
    "environment": "CANARY_ENV",
    "log_level": "CANARY_LOG_LEVEL",
    "database_url": "CANARY_DATABASE_URL",
    "public_base_url": "CANARY_PUBLIC_BASE_URL",
    "bind_host": "CANARY_BIND_HOST",
    "bind_port": "CANARY_BIND_PORT",
    "trusted_proxies": "CANARY_TRUSTED_PROXIES",
    "reverse_dns_enabled": "CANARY_REVERSE_DNS",
    "dns_timeout_ms": "CANARY_DNS_TIMEOUT_MS",
    "fingerprint_salt": "CANARY_FINGERPRINT_SALT",
    "token_default_ttl_minutes": "CANARY_TOKEN_TTL_MINUTES",
    "key_secret": "CANARY_KEY_SECRET",
    "admin_token": "CANARY_ADMIN_TOKEN",
    "cors_origins": "CANARY_CORS_ORIGINS",
    "webhook_url": "CANARY_WEBHOOK_URL",
    "webhook_timeout_ms": "CANARY_WEBHOOK_TIMEOUT_MS",
    "alert_max_attempts": "CANARY_ALERT_MAX_ATTEMPTS",
    "alert_backoff_base_ms": "CANARY_ALERT_BACKOFF_BASE_MS",
    "alert_backoff_cap_ms": "CANARY_ALERT_BACKOFF_CAP_MS",
    "smtp_host": "SMTP_HOST",
    "smtp_port": "SMTP_PORT",
    "smtp_username": "SMTP_USERNAME",
    "smtp_password": "SMTP_PASSWORD",
    "smtp_from": "SMTP_FROM",
    "smtp_to": "SMTP_TO",
    "smtp_starttls": "SMTP_STARTTLS",
    "smtp_timeout_seconds": "SMTP_TIMEOUT_SECONDS",
    "tarpit_base_ms": "CANARY_TARPIT_BASE_MS",
    "tarpit_growth": "CANARY_TARPIT_GROWTH",
    "tarpit_cap_ms": "CANARY_TARPIT_CAP_MS",
    "tarpit_window_seconds": "CANARY_TARPIT_WINDOW_SECONDS",
    "tarpit_max_ips": "CANARY_TARPIT_MAX_IPS",
    "tarpit_seed": "CANARY_TARPIT_SEED",
    "tarpit_account_id": "CANARY_TARPIT_ACCOUNT_ID",
}

_OPTIONAL_FIELDS = frozenset(
    {"key_secret", "admin_token", "webhook_url", "smtp_host", "smtp_username", "smtp_password"}
)
_BOOL_FIELDS = frozenset({"reverse_dns_enabled", "smtp_starttls"})
_INT_FIELDS = frozenset(
    {
        "bind_port",
        "dns_timeout_ms",
        "token_default_ttl_minutes",
        "webhook_timeout_ms",
        "alert_max_attempts",
        "alert_backoff_base_ms",
        "alert_backoff_cap_ms",
        "smtp_port",
        "tarpit_base_ms",
        "tarpit_cap_ms",
        "tarpit_window_seconds",
        "tarpit_max_ips",
        "tarpit_seed",
    }
)
_FLOAT_FIELDS = frozenset({"smtp_timeout_seconds", "tarpit_growth"})
_TUPLE_FIELDS = frozenset({"trusted_proxies", "cors_origins"})


def _parse_bool(env_name: str, raw: str, issues: list[str]) -> bool | None:
    lowered = raw.lower()
    if lowered in BOOL_TRUE:
        return True
    if lowered in BOOL_FALSE:
        return False
    issues.append(f"{env_name}: expected a boolean (true/false), got {raw!r}")
    return None


def _parse_int(env_name: str, raw: str, issues: list[str]) -> int | None:
    try:
        return int(raw, 10)
    except ValueError:
        issues.append(f"{env_name}: expected an integer, got {raw!r}")
        return None


def _parse_float(env_name: str, raw: str, issues: list[str]) -> float | None:
    try:
        return float(raw)
    except ValueError:
        issues.append(f"{env_name}: expected a number, got {raw!r}")
        return None


def _format_validation_error(exc: ValidationError) -> list[str]:
    issues: list[str] = []
    for error in exc.errors():
        location = error.get("loc", ())
        field = str(location[0]) if location else "settings"
        env_name = ENV_ALIASES.get(field, field.upper())
        issues.append(f"{env_name}: {error.get('msg', 'invalid value')}")
    return issues


class Settings(BaseModel):
    """Validated runtime configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    environment: str = "production"
    log_level: str = "INFO"
    database_url: str = "sqlite:///./canary.db"
    public_base_url: str = "http://127.0.0.1:8080"
    bind_host: str = "127.0.0.1"
    bind_port: int = Field(default=8080, ge=1, le=65535)

    trusted_proxies: tuple[str, ...] = ("127.0.0.1/32", "::1/128")
    reverse_dns_enabled: bool = True
    dns_timeout_ms: int = Field(default=250, ge=10, le=5000)
    fingerprint_salt: str = ""
    token_default_ttl_minutes: int = Field(default=10080, ge=1, le=525600)

    key_secret: str | None = None
    admin_token: str | None = None
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173")

    webhook_url: str | None = None
    webhook_timeout_ms: int = Field(default=3000, ge=100, le=60000)
    alert_max_attempts: int = Field(default=3, ge=1, le=10)
    alert_backoff_base_ms: int = Field(default=250, ge=1, le=60000)
    alert_backoff_cap_ms: int = Field(default=2000, ge=1, le=60000)

    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "canary@example.internal"
    smtp_to: str = ""
    smtp_starttls: bool = True
    smtp_timeout_seconds: float = Field(default=10.0, ge=1.0, le=120.0)

    tarpit_base_ms: int = Field(default=120, ge=1, le=60000)
    tarpit_growth: float = Field(default=1.45, gt=1.0, le=10.0)
    tarpit_cap_ms: int = Field(default=4000, ge=1, le=120000)
    tarpit_window_seconds: int = Field(default=300, ge=1, le=86400)
    tarpit_max_ips: int = Field(default=10000, ge=16, le=1000000)
    tarpit_seed: int = 20210914
    tarpit_account_id: str = "4172-8801-9930"

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        upper = value.strip().upper()
        if upper not in LOG_LEVELS:
            raise ValueError("must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL")
        return upper

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        candidate = value.strip()
        if candidate.startswith(SQLITE_PREFIX):
            remainder = candidate[len(SQLITE_PREFIX) :]
            if not remainder or remainder == ":memory:":
                raise ValueError("SQLite deployments require a file path, not an in-memory database")
            return candidate
        scheme = urlsplit(candidate).scheme.lower()
        if scheme not in POSTGRES_SCHEMES:
            raise ValueError("must start with sqlite:/// or use a postgresql:// URL")
        if not urlsplit(candidate).netloc:
            raise ValueError("PostgreSQL URLs must include a host")
        return candidate

    @field_validator("public_base_url")
    @classmethod
    def _validate_public_base_url(cls, value: str) -> str:
        candidate = value.strip().rstrip("/")
        parsed = urlsplit(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("must be an absolute http(s) URL")
        return candidate

    @field_validator("trusted_proxies")
    @classmethod
    def _validate_trusted_proxies(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("must list at least one CIDR")
        normalised: list[str] = []
        for item in value:
            try:
                normalised.append(str(ipaddress.ip_network(item.strip(), strict=False)))
            except ValueError as exc:
                raise ValueError(f"invalid CIDR {item!r}") from exc
        return tuple(normalised)

    @field_validator("cors_origins")
    @classmethod
    def _validate_cors_origins(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalised: list[str] = []
        for item in value:
            candidate = item.strip().rstrip("/")
            parsed = urlsplit(candidate)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError(f"invalid origin {item!r}")
            normalised.append(candidate)
        return tuple(normalised)

    @field_validator("webhook_url")
    @classmethod
    def _validate_webhook_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        candidate = value.strip()
        if not candidate:
            return None
        parsed = urlsplit(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("must be an absolute http(s) URL")
        return candidate

    @field_validator("key_secret")
    @classmethod
    def _validate_key_secret(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) < 16:
            raise ValueError("must be at least 16 characters")
        return value

    @field_validator("admin_token")
    @classmethod
    def _validate_admin_token(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) < 16:
            raise ValueError("must be at least 16 characters")
        return value

    @model_validator(mode="after")
    def _validate_relationships(self) -> Settings:
        issues: list[str] = []
        if self.tarpit_cap_ms < self.tarpit_base_ms:
            issues.append("CANARY_TARPIT_CAP_MS must be greater than or equal to CANARY_TARPIT_BASE_MS")
        if self.alert_backoff_cap_ms < self.alert_backoff_base_ms:
            issues.append(
                "CANARY_ALERT_BACKOFF_CAP_MS must be greater than or equal to "
                "CANARY_ALERT_BACKOFF_BASE_MS"
            )
        if self.smtp_host and not self.smtp_to.strip():
            issues.append("SMTP_TO must list at least one recipient when SMTP_HOST is set")
        if self.smtp_host and not self.smtp_from.strip():
            issues.append("SMTP_FROM must be set when SMTP_HOST is set")
        if issues:
            raise ValueError("; ".join(issues))
        return self

    @property
    def is_postgres(self) -> bool:
        """True when the configured database URL targets PostgreSQL."""
        return urlsplit(self.database_url).scheme.lower() in POSTGRES_SCHEMES

    @property
    def sqlite_path(self) -> Path:
        """Resolve the SQLite file path, relative to the process working directory."""
        if not self.database_url.startswith(SQLITE_PREFIX):
            raise ConfigError(["CANARY_DATABASE_URL: SQLite path requested for a non-SQLite URL"])
        raw = self.database_url[len(SQLITE_PREFIX) :]
        path = Path(raw)
        return path if path.is_absolute() else Path.cwd() / path

    def redacted_summary(self) -> dict[str, Any]:
        """Return operator safe settings values, never secrets."""
        return {
            "environment": self.environment,
            "database": "postgresql" if self.is_postgres else "sqlite",
            "public_base_url": self.public_base_url,
            "reverse_dns": self.reverse_dns_enabled,
            "key_sealing": bool(self.key_secret),
            "admin_auth": bool(self.admin_token),
            "webhook": bool(self.webhook_url),
            "smtp": bool(self.smtp_host),
            "tarpit_base_ms": self.tarpit_base_ms,
            "tarpit_growth": self.tarpit_growth,
            "tarpit_cap_ms": self.tarpit_cap_ms,
        }

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Build settings from environment variables, collecting every issue."""
        source = os.environ if environ is None else environ
        values: dict[str, Any] = {}
        issues: list[str] = []
        for field, env_name in ENV_ALIASES.items():
            raw = source.get(env_name)
            if raw is None:
                continue
            raw = raw.strip()
            if field in _TUPLE_FIELDS:
                values[field] = tuple(part for part in (item.strip() for item in raw.split(",")) if part)
            elif field in _OPTIONAL_FIELDS:
                values[field] = raw or None
            elif field in _BOOL_FIELDS:
                parsed_bool = _parse_bool(env_name, raw, issues)
                if parsed_bool is not None:
                    values[field] = parsed_bool
            elif field in _INT_FIELDS:
                parsed_int = _parse_int(env_name, raw, issues)
                if parsed_int is not None:
                    values[field] = parsed_int
            elif field in _FLOAT_FIELDS:
                parsed_float = _parse_float(env_name, raw, issues)
                if parsed_float is not None:
                    values[field] = parsed_float
            else:
                values[field] = raw
        if issues:
            raise ConfigError(issues)
        try:
            return cls(**values)
        except ValidationError as exc:
            raise ConfigError(_format_validation_error(exc)) from exc
