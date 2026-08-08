from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Valley Vista Psychiatry EHR API"
    app_version: str = "0.2.0"
    database_url: str = "sqlite:///valley_vista_ehr.db"
    jwt_algorithm: str = "HS256"
    jwt_secret: str = "dev-only-change-me"
    access_token_minutes: int = 60

    model_config = SettingsConfigDict(env_prefix="VV_EHR_", env_file=".env", extra="ignore")


settings = Settings()
