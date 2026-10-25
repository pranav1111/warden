from warden.config import Settings


def test_defaults_point_at_local_services():
    s = Settings(_env_file=None)
    assert s.upstream_url.startswith("http://localhost")
    assert s.target_url == "http://localhost:8000"


def test_environment_overrides(monkeypatch):
    monkeypatch.setenv("WARDEN_DEVICE", "cpu")
    assert Settings(_env_file=None).device == "cpu"
