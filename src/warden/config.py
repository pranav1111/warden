"""Settings from environment variables (prefix WARDEN_) or a .env file."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WARDEN_", env_file=".env", extra="ignore")

    upstream_url: str = "http://localhost:11434/v1"        # the real model (Ollama, OpenAI-compatible)
    target_url: str = "http://localhost:8000"              # Paragraf, the system under test
    device: str = "mps"                                    # mps (Apple GPU), cuda or cpu for the classifier
    classifier_dir: str = "models/injection-clf"           # written by python -m warden.ml.train
    upstream_api_key: str = ""                             # sent to the upstream; clients never see it (Ollama ignores it)
    policy: str = "policy.yaml"                            # what is checked and limited (warden.policy)
    audit_key: str = ""                                    # secret for the fingerprints in the audit log, at least 32 characters


settings = Settings()
