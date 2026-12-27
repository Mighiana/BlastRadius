from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID


# The issuer of accounts that sign in with GitHub. No OIDC provider may use it.
GITHUB_ISSUER = "https://github.com"


@dataclass(frozen=True)
class Settings:
    environment: str = "development"
    database_url: str = "sqlite:///./.blastradius/server.db"
    data_dir: Path = Path(".blastradius")
    static_dir: Path = Path("web/dist")
    public_url: str = "http://localhost:8000"
    session_secret: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    auth_mode: str = "disabled"
    oidc_issuer: str = ""
    oidc_provider_name: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    admin_enabled: bool = False
    web_admin_user_ids: tuple[str, ...] = ()
    github_app_id: int = 0
    github_app_slug: str = ""
    github_private_key_file: Path | None = field(default=None, repr=False)
    github_webhook_secret: str = field(default="", repr=False)
    # Lets a workspace admin connect a GitHub account by signing in there. Off unless set.
    github_self_service: bool = False
    github_client_id: str = ""
    github_client_secret: str = field(default="", repr=False)
    # Lets a person sign in with GitHub beside the OIDC provider. Off unless set.
    github_sign_in: bool = False
    max_body_bytes: int = 1_048_576
    max_files: int = 60
    max_resources: int = 300
    max_jobs: int = 8
    workers: int = 2
    job_timeout_seconds: int = 30
    # PostgreSQL connection pool; the defaults are SQLAlchemy's own.
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_pool_timeout_seconds: int = 30
    db_pool_recycle_seconds: int = 0
    db_connect_timeout_seconds: int = 10
    session_ttl_seconds: int = 28_800
    rate_limit: int = 180
    auth_rate_limit: int = 15
    demo_rate_limit: int = 60
    webhook_rate_limit: int = 600
    trust_proxy_headers: bool = False
    client_address_header: str = ""
    replay: bool = True
    auto_migrate: bool = True
    lease_wait_seconds: int = 0
    shutdown_drain_seconds: int = 20
    retention_sweep_seconds: int = 0
    demo_cache: Path | None = None
    log_level: str = "INFO"
    # The commit that runs, when the host says it. Only shown.
    revision: str = ""
    # Off unless set. The address may contain a secret, so it is never logged.
    error_webhook_url: str = field(default="", repr=False)

    @property
    def production(self) -> bool:
        return self.environment == "production"

    @property
    def secure_cookies(self) -> bool:
        return self.production or urlsplit(self.public_url).scheme == "https"

    @property
    def billing_enabled(self) -> bool:
        return False

    @property
    def github_enabled(self) -> bool:
        return bool(
            self.github_app_id
            and self.github_app_slug
            and self.github_private_key_file
            and self.github_webhook_secret
        )

    @property
    def github_self_service_enabled(self) -> bool:
        return bool(
            self.github_self_service
            and self.github_enabled
            and self.github_client_id
            and self.github_client_secret
        )

    def validate(self) -> None:
        if len(self.web_admin_user_ids) > 50 or any(
            str(UUID(value)) != value for value in self.web_admin_user_ids
        ):
            raise ValueError("BR_WEB_ADMIN_USER_IDS requires at most 50 canonical user UUIDs")
        if self.github_app_id < 0:
            raise ValueError("BR_GITHUB_APP_ID must be nonnegative (0 disables integration)")
        if self.client_address_header and not re.fullmatch(
            r"[a-z0-9-]{1,64}", self.client_address_header
        ):
            raise ValueError("BR_CLIENT_ADDRESS_HEADER must be a header name")
        if self.github_webhook_secret and len(self.github_webhook_secret) < 32:
            raise ValueError("GitHub webhook secret must contain at least 32 characters")
        if self.github_client_id and not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", self.github_client_id):
            raise ValueError("Invalid GitHub client ID")
        if self.github_self_service and not self.github_self_service_enabled:
            raise ValueError(
                "BR_GITHUB_SELF_SERVICE requires the GitHub App, BR_GITHUB_CLIENT_ID "
                "and BR_GITHUB_CLIENT_SECRET"
            )
        if self.github_sign_in and not (
            self.auth_mode == "oidc" and self.github_client_id and self.github_client_secret
        ):
            raise ValueError(
                "BR_GITHUB_SIGN_IN requires BR_AUTH_MODE=oidc, BR_GITHUB_CLIENT_ID "
                "and BR_GITHUB_CLIENT_SECRET"
            )
        if self.oidc_issuer.strip().rstrip("/").lower() == GITHUB_ISSUER:
            # Accounts of the GitHub sign-in are stored under this issuer.
            raise ValueError(f"BR_OIDC_ISSUER must not be {GITHUB_ISSUER}")
        if self.github_app_slug and (
            len(self.github_app_slug) > 100
            or not all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in self.github_app_slug)
        ):
            raise ValueError("Invalid GitHub App slug")
        if self.environment not in {"development", "test", "preview", "production"}:
            raise ValueError("BR_ENV must be development, test, preview or production")
        if self.auth_mode not in {"disabled", "demo", "oidc"}:
            raise ValueError("BR_AUTH_MODE must be disabled, demo or oidc")
        if (
            len(self.oidc_provider_name) > 40
            or not all(character.isprintable() for character in self.oidc_provider_name)
            or any(character in "<>" for character in self.oidc_provider_name)
        ):
            raise ValueError("BR_OIDC_PROVIDER_NAME must be at most 40 printable characters without angle brackets")
        if len(self.session_secret) < 32:
            raise ValueError("Session secret must contain at least 32 characters")
        if not self.database_url.startswith(("sqlite:///", "postgresql+psycopg://")):
            raise ValueError("Use SQLite or PostgreSQL with psycopg")
        url = urlsplit(self.public_url)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
            or url.username is not None
            or "*" in url.netloc
            or "\\" in self.public_url
            or any(c.isspace() for c in self.public_url)
        ):
            raise ValueError("BR_PUBLIC_URL must be an origin without credentials or path")
        if url.port == 0:
            raise ValueError("BR_PUBLIC_URL must use a valid port")
        if self.environment in {"preview", "production"} and url.scheme != "https":
            raise ValueError("Preview and production require an explicit HTTPS BR_PUBLIC_URL")
        if self.production and (
            self.auth_mode != "oidc"
            or len(self.session_secret) < 32
            or not self.database_url.startswith("postgresql+psycopg://")
            or url.scheme != "https"
            or self.auto_migrate
        ):
            raise ValueError(
                "Production requires OIDC, PostgreSQL, HTTPS, a session secret and explicit migrations"
            )
        if self.production:
            hostname = url.hostname or ""
            if hostname in {"localhost", "127.0.0.1", "::1", "0.0.0.0"} or hostname.endswith(
                (".localhost", ".local", ".internal")
            ):
                raise ValueError("Production BR_PUBLIC_URL must not use a local hostname")
            if len(set(self.session_secret)) < 10 or self.session_secret in {
                self.oidc_client_secret,
                self.github_webhook_secret,
                self.github_client_secret,
            }:
                raise ValueError("Production session secret must not be a low-entropy or placeholder value")
            if self.log_level == "DEBUG":
                raise ValueError("Production BR_LOG_LEVEL must not be DEBUG")
            github_configured = (
                bool(self.github_app_id),
                bool(self.github_app_slug),
                self.github_private_key_file is not None,
                bool(self.github_webhook_secret),
            )
            if any(github_configured) and not all(github_configured):
                raise ValueError(
                    "GitHub App requires BR_GITHUB_APP_ID, BR_GITHUB_APP_SLUG, "
                    "BR_GITHUB_PRIVATE_KEY_FILE and BR_GITHUB_WEBHOOK_SECRET together"
                )
            if all(github_configured) and (
                self.github_private_key_file is None or not self.github_private_key_file.is_file()
            ):
                raise ValueError("BR_GITHUB_PRIVATE_KEY_FILE must be an existing regular file")
            if not urlsplit(self.database_url).hostname:
                raise ValueError("Production PostgreSQL URL must include a hostname")
        if self.auth_mode == "oidc":
            issuer = urlsplit(self.oidc_issuer)
            if (
                issuer.scheme != "https"
                or not issuer.hostname
                or issuer.username
                or issuer.query
                or issuer.fragment
                or len(self.oidc_issuer) > 512
                or not self.oidc_client_id
                or not self.oidc_client_secret
            ):
                raise ValueError("OIDC requires HTTPS issuer, client ID and client secret")
        if (
            min(
                self.max_body_bytes,
                self.max_files,
                self.max_resources,
                self.max_jobs,
                self.workers,
                self.job_timeout_seconds,
                self.session_ttl_seconds,
                self.rate_limit,
                self.auth_rate_limit,
                self.demo_rate_limit,
                self.webhook_rate_limit,
            )
            < 1
        ):
            raise ValueError("Limits must be positive")
        if not (
            1 <= self.db_pool_size <= 50
            and 0 <= self.db_max_overflow <= 50
            and 1 <= self.db_pool_timeout_seconds <= 300
            and 0 <= self.db_pool_recycle_seconds <= 86_400
            and 1 <= self.db_connect_timeout_seconds <= 120
        ):
            raise ValueError("Database pool settings are out of range")
        if not 0 <= self.lease_wait_seconds <= 600:
            raise ValueError("BR_LEASE_WAIT_SECONDS must be between 0 and 600")
        if not 0 <= self.shutdown_drain_seconds <= 120:
            raise ValueError("BR_SHUTDOWN_DRAIN_SECONDS must be between 0 and 120")
        if self.retention_sweep_seconds != 0 and not 60 <= self.retention_sweep_seconds <= 86400:
            raise ValueError("BR_RETENTION_SWEEP_SECONDS must be 0 or between 60 and 86400")
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise ValueError("BR_LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR")
        if self.error_webhook_url and not self.error_webhook_url.startswith("https://"):
            raise ValueError("BR_ERROR_WEBHOOK_URL must be an https:// address")
        if self.workers > self.max_jobs:
            raise ValueError("Workers cannot exceed job capacity")

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        production = env.get("BR_ENV") == "production"
        database_url = env.get("BR_DATABASE_URL", "sqlite:///./.blastradius/server.db")
        for prefix in ("postgres://", "postgresql://"):
            if database_url.startswith(prefix):
                database_url = "postgresql+psycopg://" + database_url[len(prefix) :]
                break
        commit = env.get("RENDER_GIT_COMMIT", "")
        settings = cls(
            environment=env.get("BR_ENV", "development"),
            database_url=database_url,
            revision=commit if re.fullmatch(r"[0-9a-f]{40}", commit) else "",
            data_dir=Path(env.get("BR_DATA_DIR", ".blastradius")),
            static_dir=Path(env.get("BR_STATIC_DIR", "web/dist")),
            public_url=env.get(
                "BR_PUBLIC_URL",
                "" if env.get("BR_ENV") in {"preview", "production"} else "http://localhost:8000",
            ).rstrip("/"),
            session_secret=env.get(
                "BR_SESSION_SECRET", "" if production else secrets.token_urlsafe(48)
            ),
            auth_mode=env.get("BR_AUTH_MODE", "disabled"),
            oidc_issuer=env.get("BR_OIDC_ISSUER", ""),
            oidc_provider_name=env.get("BR_OIDC_PROVIDER_NAME", ""),
            oidc_client_id=env.get("BR_OIDC_CLIENT_ID", ""),
            oidc_client_secret=env.get("BR_OIDC_CLIENT_SECRET", ""),
            admin_enabled=env.get("BR_ADMIN_ENABLED") == "true",
            web_admin_user_ids=tuple(
                value.strip()
                for value in env.get("BR_WEB_ADMIN_USER_IDS", "").split(",")
                if value.strip()
            ),
            github_app_id=int(env.get("BR_GITHUB_APP_ID", "0")),
            github_app_slug=env.get("BR_GITHUB_APP_SLUG", ""),
            github_private_key_file=(
                Path(env["BR_GITHUB_PRIVATE_KEY_FILE"])
                if env.get("BR_GITHUB_PRIVATE_KEY_FILE")
                else None
            ),
            github_webhook_secret=env.get("BR_GITHUB_WEBHOOK_SECRET", ""),
            github_self_service=env.get("BR_GITHUB_SELF_SERVICE") == "true",
            github_client_id=env.get("BR_GITHUB_CLIENT_ID", "").strip(),
            github_client_secret=env.get("BR_GITHUB_CLIENT_SECRET", "").strip(),
            github_sign_in=env.get("BR_GITHUB_SIGN_IN") == "true",
            max_body_bytes=int(env.get("BR_MAX_BODY_BYTES", "1048576")),
            max_files=int(env.get("BR_MAX_FILES", "60")),
            max_resources=int(env.get("BR_MAX_RESOURCES", "300")),
            max_jobs=int(env.get("BR_MAX_JOBS", "8")),
            workers=int(env.get("BR_WORKERS", "2")),
            job_timeout_seconds=int(env.get("BR_JOB_TIMEOUT", "30")),
            db_pool_size=int(env.get("BR_DB_POOL_SIZE", "5")),
            db_max_overflow=int(env.get("BR_DB_MAX_OVERFLOW", "10")),
            db_pool_timeout_seconds=int(env.get("BR_DB_POOL_TIMEOUT", "30")),
            db_pool_recycle_seconds=int(env.get("BR_DB_POOL_RECYCLE", "0")),
            db_connect_timeout_seconds=int(env.get("BR_DB_CONNECT_TIMEOUT", "10")),
            session_ttl_seconds=int(env.get("BR_SESSION_TTL", "28800")),
            rate_limit=int(env.get("BR_RATE_LIMIT", "180")),
            auth_rate_limit=int(env.get("BR_AUTH_RATE_LIMIT", "15")),
            demo_rate_limit=int(env.get("BR_DEMO_RATE_LIMIT", "60")),
            webhook_rate_limit=int(env.get("BR_WEBHOOK_RATE_LIMIT", "600")),
            trust_proxy_headers=env.get("BR_TRUST_PROXY_HEADERS") == "true",
            # Render puts every service behind Cloudflare, which sets this header itself.
            client_address_header=env.get(
                "BR_CLIENT_ADDRESS_HEADER",
                "cf-connecting-ip" if env.get("RENDER") == "true" else "",
            ).lower(),
            replay=env.get("BR_REPLAY", "true") == "true",
            auto_migrate=env.get("BR_AUTO_MIGRATE", "false" if production else "true") == "true",
            lease_wait_seconds=int(env.get("BR_LEASE_WAIT_SECONDS", "0")),
            shutdown_drain_seconds=int(env.get("BR_SHUTDOWN_DRAIN_SECONDS", "20")),
            retention_sweep_seconds=int(env.get("BR_RETENTION_SWEEP_SECONDS", "0")),
            demo_cache=Path(env["BR_DEMO_CACHE"]) if env.get("BR_DEMO_CACHE") else None,
            log_level=env.get("BR_LOG_LEVEL", "INFO"),
            error_webhook_url=env.get("BR_ERROR_WEBHOOK_URL", ""),
        )
        settings.validate()
        # Imported here because the plans import the database models. A wrong value stops the start.
        from blastradius.server.plans import more_checks

        more_checks(env.get("BR_MORE_CHECKS", ""))
        return settings


def provider_name(settings: Settings) -> str | None:
    if settings.oidc_provider_name:
        return settings.oidc_provider_name
    hostname = urlsplit(settings.oidc_issuer).hostname
    if not hostname:
        return None
    hostname = hostname.lower()
    if hostname == "accounts.google.com":
        return "Google"
    if hostname.endswith((".microsoftonline.com", ".microsoft.com", "login.live.com")):
        return "Microsoft"
    if hostname.endswith((".okta.com", ".oktapreview.com")):
        return "Okta"
    if hostname.endswith(".auth0.com"):
        return "Auth0"
    if hostname.endswith(".amazonaws.com"):
        return "Amazon Cognito"
    return hostname[:40]
