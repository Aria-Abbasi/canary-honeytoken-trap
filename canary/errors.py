"""Typed exception hierarchy shared by the platform."""

from __future__ import annotations

from collections.abc import Iterable


class CanaryError(Exception):
    """Base class for every error raised by the canary platform."""


class ConfigError(CanaryError):
    """Raised when environment configuration is missing or invalid."""

    def __init__(self, issues: Iterable[str]) -> None:
        self.issues = tuple(issues)
        super().__init__("; ".join(self.issues))


class DatabaseError(CanaryError):
    """Raised when the persistence layer cannot complete an operation."""


class BackendUnavailable(DatabaseError):
    """Raised when the configured database backend cannot be loaded."""


class KeyringError(CanaryError):
    """Raised when signing keys cannot be created, sealed or unsealed."""


class TokenError(CanaryError):
    """Base class for token failures detected after parsing."""

    def __init__(
        self,
        message: str,
        *,
        token_id: str | None = None,
        reason: str = "invalid",
    ) -> None:
        self.token_id = token_id
        self.reason = reason
        super().__init__(message)


class InvalidToken(TokenError):
    """The token is malformed, unregistered, or its MAC does not match."""


class RevokedToken(TokenError):
    """The token is valid but has been revoked by an operator."""


class ExpiredToken(TokenError):
    """The token is valid but its TTL has elapsed."""


class TokenNotFound(TokenError):
    """No stored token exists for the requested identifier."""


class TokenValidationError(CanaryError):
    """A mint request failed local validation."""


class UnknownArtifactKind(CanaryError):
    """The requested decoy artifact kind is not supported."""


class AlertDeliveryError(CanaryError):
    """An alert channel rejected or failed a delivery attempt."""
