from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="dev", alias="APP_ENV")
    mongo_uri: str = Field(alias="MONGO_URI")
    mongo_db: str = Field(default="sentinelx", alias="MONGO_DB")

    jwt_secret: str = Field(alias="JWT_SECRET")
    jwt_issuer: str = Field(default="sentinelx", alias="JWT_ISSUER")
    jwt_audience: str = Field(default="sentinelx-dashboard", alias="JWT_AUDIENCE")
    jwt_lifetime_hours: int = Field(default=8, alias="JWT_LIFETIME_HOURS")
    cookie_secure: bool = Field(default=False, alias="COOKIE_SECURE")
    cookie_name: str = "sentinelx_session"

    cors_origin: str = Field(default="http://127.0.0.1:3000", alias="CORS_ORIGIN")
    log_default_tz: str = Field(default="UTC", alias="LOG_DEFAULT_TZ")
    log_default_year: int = Field(default=2026, alias="LOG_DEFAULT_YEAR")
    grace_period_seconds: int = Field(default=60, alias="GRACE_PERIOD_SECONDS")
    event_retention_days: int = Field(default=30, alias="EVENT_RETENTION_DAYS")
    queue_size: int = Field(default=10000, alias="QUEUE_SIZE")
    rate_limit_login_per_minute: int = Field(default=5, alias="RATE_LIMIT_LOGIN_PER_MINUTE")

    rules_dir: str = Field(default="rules", alias="RULES_DIR")
    detection_key_cap: int = Field(default=50000, alias="DETECTION_KEY_CAP")
    evidence_event_cap: int = Field(default=100, alias="EVIDENCE_EVENT_CAP")
    evidence_snapshot_cap: int = Field(default=20, alias="EVIDENCE_SNAPSHOT_CAP")
    warm_start_enabled: bool = Field(default=True, alias="WARM_START_ENABLED")

    geoip_city_db: str = Field(default="", alias="GEOIP_CITY_DB")
    geoip_asn_db: str = Field(default="", alias="GEOIP_ASN_DB")
    correlation_window_seconds: int = Field(default=1800, alias="CORRELATION_WINDOW_SECONDS")

    risk_severity_low: int = Field(default=20, alias="RISK_SEVERITY_LOW")
    risk_severity_medium: int = Field(default=40, alias="RISK_SEVERITY_MEDIUM")
    risk_severity_high: int = Field(default=60, alias="RISK_SEVERITY_HIGH")
    risk_severity_critical: int = Field(default=80, alias="RISK_SEVERITY_CRITICAL")
    risk_confidence_low: int = Field(default=-10, alias="RISK_CONFIDENCE_LOW")
    risk_confidence_medium: int = Field(default=0, alias="RISK_CONFIDENCE_MEDIUM")
    risk_confidence_high: int = Field(default=5, alias="RISK_CONFIDENCE_HIGH")
    risk_volume_factor: int = Field(default=2, alias="RISK_VOLUME_FACTOR")
    risk_volume_cap: int = Field(default=10, alias="RISK_VOLUME_CAP")
    risk_feed_match: int = Field(default=15, alias="RISK_FEED_MATCH")
    risk_tactic_bonus: int = Field(default=5, alias="RISK_TACTIC_BONUS")
    risk_tactic_bonus_cap: int = Field(default=15, alias="RISK_TACTIC_BONUS_CAP")
    risk_band_critical: int = Field(default=80, alias="RISK_BAND_CRITICAL")
    risk_band_high: int = Field(default=60, alias="RISK_BAND_HIGH")
    risk_band_medium: int = Field(default=40, alias="RISK_BAND_MEDIUM")

    def validate_runtime(self) -> None:
        if self.app_env.lower() not in {"dev", "test"}:
            if not self.jwt_secret or self.jwt_secret.startswith("CHANGE_ME"):
                raise RuntimeError("JWT_SECRET must be set to a strong secret outside dev/test")
        if len(self.jwt_secret.encode("utf-8")) < 32:
            raise RuntimeError("JWT_SECRET must be at least 32 bytes")


def get_settings() -> Settings:
    settings = Settings()  # type: ignore[call-arg]
    settings.validate_runtime()
    return settings
