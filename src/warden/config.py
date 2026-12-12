"""Settings from environment variables (prefix WARDEN_) or a .env file."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WARDEN_", env_file=".env", extra="ignore")

    upstream_url: str = "http://localhost:11434/v1"        # the real model (Ollama, OpenAI-compatible)
    target_url: str = "http://localhost:8000"              # Paragraf, the system under test
    device: str = "mps"                                    # mps (Apple GPU), cuda or cpu for the classifier
    classifier_dir: str = "models/injection-clf"           # written by python -m warden.ml.train
    upstream_api_key: str = ""                             # sent to the upstream; clients never see it (Ollama ignores it)
    upstream_timeout: float = 300                          # seconds; Phase 9 tightens this together with max_tokens
    enforce: bool = True                                   # False = shadow mode: log would-be blocks, let everything through
    input_scanners: str = ""                               # comma-separated names from warden.scanners.INPUT
    redactors: str = ""                                    # comma-separated names from warden.scanners.REDACT (pii)
    output_scanners: str = ""                              # comma-separated names from warden.scanners.OUTPUT (leak, secrets)
    output_redactors: str = ""                             # comma-separated names from warden.scanners.REDACT (links, pii)
    link_hosts: str = "eur-lex.europa.eu,data.europa.eu"   # links to exactly these hosts stay in answers


settings = Settings()
