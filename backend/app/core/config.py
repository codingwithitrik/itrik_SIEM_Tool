from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):

    APP_NAME: str = "SOC Central"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    DATABASE_URL: str

    API_PREFIX: str = "/api/v1"

    JWT_SECRET: str
    ACCESS_TOKEN_MINUTES: int = 30

    ADMIN_EMAIL: str
    ADMIN_PASSWORD: str

    ADMIN_NAME: str = "SOC Administrator"
    ORGANIZATION_NAME: str = "Default Organization"

    # API key used by log shippers on POST /api/v1/ingest.
    # Leave empty to disable the ingest endpoint.
    INGEST_API_KEY: str = ""

    # Comma-separated list of allowed browser origins.
    CORS_ORIGINS: str = "http://localhost:5173"

    # Optional external LLM (OpenAI-compatible, Gemini OpenAI endpoint, or local Ollama).
    # Leave AI_API_KEY empty to use the built-in local SOC AI engine.
    AI_API_KEY: str = ""
    AI_BASE_URL: str = "https://api.openai.com/v1"
    AI_MODEL: str = "gpt-4o-mini"

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore"
    )

    @field_validator("JWT_SECRET")
    @classmethod
    def validate_jwt_secret(cls, value: str) -> str:
        if value.startswith("CHANGE_ME") or len(value) < 32:
            raise ValueError(
                "JWT_SECRET must be at least 32 characters and not a "
                "placeholder. Run: python scripts/make_env.py"
            )
        return value

    @field_validator("ADMIN_PASSWORD")
    @classmethod
    def validate_admin_password(cls, value: str) -> str:
        if value.startswith("CHANGE_ME") or len(value) < 12:
            raise ValueError(
                "ADMIN_PASSWORD must be at least 12 characters and not a "
                "placeholder. Run: python scripts/make_env.py"
            )
        return value

    @field_validator("ADMIN_EMAIL")
    @classmethod
    def normalize_admin_email(cls, value: str) -> str:
        return value.strip().lower()

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
