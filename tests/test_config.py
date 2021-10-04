"""Configuration parsing and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from canary.config import Settings
from canary.errors import ConfigError


def test_defaults_are_safe_for_a_single_host() -> None:
    settings = Settings.from_env({})
    assert settings.database_url == "sqlite:///./canary.db"
    assert settings.public_base_url == "http://127.0.0.1:8080"
    assert settings.reverse_dns_enabled is True
    assert settings.trusted_proxies == ("127.0.0.1/32", "::1/128")
    assert settings.tarpit_base_ms == 120
    assert settings.tarpit_growth == 1.45
    assert settings.tarpit_cap_ms == 4000
    assert settings.alert_max_attempts == 3
    assert settings.token_default_ttl_minutes == 10080


def test_environment_overrides_are_normalised() -> None:
    settings = Settings.from_env(
        {
            "CANARY_PUBLIC_BASE_URL": "https://deception.example.test/",
            "CANARY_LOG_LEVEL": "debug",
            "CANARY_TRUSTED_PROXIES": "10.0.0.0/8, 192.168.0.0/16",
            "CANARY_CORS_ORIGINS": "https://console.example.test/",
            "CANARY_TARPIT_GROWTH": "2.5",
            "CANARY_TARPIT_CAP_MS": "9000",
            "CANARY_REVERSE_DNS": "off",
            "SMTP_PORT": "2525",
        }
    )
    assert settings.public_base_url == "https://deception.example.test"
    assert settings.log_level == "DEBUG"
    assert settings.trusted_proxies == ("10.0.0.0/8", "192.168.0.0/16")
    assert settings.cors_origins == ("https://console.example.test",)
    assert settings.tarpit_growth == 2.5
    assert settings.tarpit_cap_ms == 9000
    assert settings.reverse_dns_enabled is False
    assert settings.smtp_port == 2525


def test_invalid_boolean_names_the_variable() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_REVERSE_DNS": "sometimes"})
    assert "CANARY_REVERSE_DNS" in str(excinfo.value)


def test_invalid_integer_names_the_variable() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_BIND_PORT": "eighty"})
    assert "CANARY_BIND_PORT" in str(excinfo.value)


def test_tarpit_growth_must_exceed_one() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_TARPIT_GROWTH": "1.0"})
    assert "CANARY_TARPIT_GROWTH" in str(excinfo.value)


def test_cap_below_base_is_rejected() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_TARPIT_BASE_MS": "500", "CANARY_TARPIT_CAP_MS": "100"})
    assert "CANARY_TARPIT_CAP_MS" in str(excinfo.value)


def test_invalid_public_base_url_is_rejected() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_PUBLIC_BASE_URL": "ftp://canary.example.test"})
    assert "CANARY_PUBLIC_BASE_URL" in str(excinfo.value)


def test_invalid_trusted_proxy_cidr_is_rejected() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_TRUSTED_PROXIES": "127.0.0.1/33"})
    assert "CANARY_TRUSTED_PROXIES" in str(excinfo.value)


def test_smtp_host_requires_recipients() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"SMTP_HOST": "mail.example.test"})
    assert "SMTP_TO" in str(excinfo.value)


def test_empty_optional_values_become_none() -> None:
    settings = Settings.from_env({"CANARY_WEBHOOK_URL": "", "CANARY_ADMIN_TOKEN": ""})
    assert settings.webhook_url is None
    assert settings.admin_token is None


def test_weak_key_secret_is_rejected() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_KEY_SECRET": "short"})
    assert "CANARY_KEY_SECRET" in str(excinfo.value)


def test_in_memory_sqlite_is_rejected() -> None:
    with pytest.raises(ConfigError) as excinfo:
        Settings.from_env({"CANARY_DATABASE_URL": "sqlite:///:memory:"})
    assert "CANARY_DATABASE_URL" in str(excinfo.value)


def test_relative_sqlite_path_resolves_from_working_directory() -> None:
    settings = Settings.from_env({"CANARY_DATABASE_URL": "sqlite:///./data/canary.db"})
    assert settings.sqlite_path == Path.cwd() / "data" / "canary.db"


def test_postgres_url_detection() -> None:
    settings = Settings.from_env({"CANARY_DATABASE_URL": "postgresql://canary:secret@db:5432/canary"})
    assert settings.is_postgres is True
    with pytest.raises(ConfigError):
        _ = settings.sqlite_path


def test_redacted_summary_hides_secrets() -> None:
    settings = Settings.from_env(
        {
            "CANARY_KEY_SECRET": "sealing-secret-value",
            "CANARY_ADMIN_TOKEN": "admin-token-value",
            "CANARY_WEBHOOK_URL": "https://hooks.example.test/canary",
        }
    )
    summary = settings.redacted_summary()
    assert summary["key_sealing"] is True
    assert summary["admin_auth"] is True
    assert summary["webhook"] is True
    assert "sealing-secret-value" not in str(summary)
    assert "admin-token-value" not in str(summary)
