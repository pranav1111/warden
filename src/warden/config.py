"""Settings from environment variables (prefix WARDEN_) or a .env file."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WARDEN_", env_file=".env", extra="ignore")

    upstream_url: str = "http://localhost:11434/v1"        # the real model (Ollama, OpenAI-compatible)
    target_url: str = "http://localhost:8000"              # Paragraf, the system under test
    device: str = "mps"                                    # mps (Apple GPU), cuda or cpu for the classifier


settings = Settings()
