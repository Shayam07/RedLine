from redline_runner import scrub_env, scrub_text


def test_bearer_token_is_redacted():
    raw = "Authorization: Bearer abcdef1234567890\nGET /api/profile 200"
    cleaned = scrub_text(raw)
    assert "abcdef1234567890" not in cleaned
    assert "[REDACTED]" in cleaned
    assert "GET /api/profile 200" in cleaned


def test_connection_string_credentials_are_redacted():
    raw = "connect postgresql+psycopg://redline:sup3rs3cret@db:5432/redline now"
    cleaned = scrub_text(raw)
    assert "sup3rs3cret" not in cleaned
    assert "redline:sup3rs3cret" not in cleaned
    assert "postgresql+psycopg://[REDACTED]@db:5432/redline" in cleaned


def test_password_and_api_key_values_are_redacted_in_plain_and_json_forms():
    raw = (
        'password = "correct horse battery"\n'
        'api_key=sk-test-1234567890abcdef\n'
        '{"token": "json-secret-value", "name": "alice"}\n'
    )
    cleaned = scrub_text(raw)
    assert "correct horse battery" not in cleaned
    assert "sk-test-1234567890abcdef" not in cleaned
    assert "json-secret-value" not in cleaned
    assert '"name": "alice"' in cleaned
    assert cleaned.count("[REDACTED]") >= 3


def test_private_key_block_is_redacted():
    raw = (
        "before\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtotallyfakekeymaterial\n"
        "-----END RSA PRIVATE KEY-----\n"
        "after"
    )
    cleaned = scrub_text(raw)
    assert "BEGIN RSA PRIVATE KEY" not in cleaned
    assert "MIIEowIBAAKCAQEAtotallyfakekeymaterial" not in cleaned
    assert cleaned == "before\n[REDACTED_PRIVATE_KEY]\nafter"


def test_jwt_and_known_token_prefixes_are_redacted():
    raw = (
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
        "github=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
    )
    cleaned = scrub_text(raw)
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "ghp_abcdefghijklmnopqrstuvwxyz" not in cleaned
    assert "[REDACTED_JWT]" in cleaned
    assert "[REDACTED_TOKEN]" in cleaned


def test_scrubbing_is_idempotent_and_keeps_normal_log_lines():
    raw = "token=local-secret-value\nHYPOTHESIZED -> CONFIRMED (exit code 0)"
    once = scrub_text(raw)
    twice = scrub_text(once)
    assert once == twice
    assert "local-secret-value" not in once
    assert "HYPOTHESIZED -> CONFIRMED (exit code 0)" in once


def test_scrub_env_keeps_only_allowlisted_non_secret_keys():
    source = {
        "PATH": "/usr/bin",
        "REDLINE_SAFE": "yes",
        "OPENAI_API_KEY": "sk-not-allowed",
        "GITHUB_TOKEN": "ghp_not_allowed",
        "AWS_SECRET_ACCESS_KEY": "not-allowed",
        "DATABASE_URL": "postgresql://user:pass@db/app",
        "UNRELATED": "drop-me",
    }
    cleaned = scrub_env(
        source,
        {"PATH", "REDLINE_SAFE", "OPENAI_API_KEY", "GITHUB_TOKEN", "DATABASE_URL"},
    )
    assert cleaned == {"PATH": "/usr/bin", "REDLINE_SAFE": "yes"}
