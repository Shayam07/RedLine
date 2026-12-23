from pathlib import Path

from redline_analyzer import AnalysisResult, analyze_target, load_openapi

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = REPO_ROOT / "fixtures" / "fastapi-vuln-demo"


def test_fixture_has_six_routes_and_three_negative_controls():
    result = analyze_target(FIXTURE)
    assert isinstance(result, AnalysisResult)
    assert len(result.endpoints) == 6
    assert len(result.clean_endpoints) == 3

    clean_paths = {endpoint.path for endpoint in result.clean_endpoints}
    assert clean_paths == {"/api/health", "/api/invoices", "/api/profile"}


def test_analyzer_finds_exactly_the_three_expected_candidate_categories():
    result = analyze_target(FIXTURE)
    assert len(result.candidates) == 3

    by_path = {candidate.path: candidate for candidate in result.candidates}
    assert set(by_path) == {
        "/api/invoices/{invoice_id}",
        "/api/admin/users/{user_id}/deactivate",
        "/api/projects/search",
    }

    bola = by_path["/api/invoices/{invoice_id}"]
    assert bola.category == "bola"
    assert bola.rule_id == "REDLINE-BOLA-001"
    assert bola.metadata["table"] == "invoices"
    assert bola.metadata["identifier_param"] == "invoice_id"

    missing_auth = by_path["/api/admin/users/{user_id}/deactivate"]
    assert missing_auth.category == "missing_auth"
    assert missing_auth.rule_id == "REDLINE-AUTH-001"
    assert missing_auth.method == "POST"

    sqli = by_path["/api/projects/search"]
    assert sqli.category == "sqli"
    assert sqli.rule_id == "REDLINE-SQLI-001"
    assert sqli.metadata["table"] == "projects"


def test_auth_dependencies_and_database_sinks_are_mapped():
    result = analyze_target(FIXTURE)
    endpoints = {endpoint.path: endpoint for endpoint in result.endpoints}

    assert endpoints["/api/health"].auth == "none"
    assert endpoints["/api/health"].risk == "clean"
    assert endpoints["/api/health"].db_sink == "none"

    invoices = endpoints["/api/invoices"]
    assert invoices.auth == "user"
    assert invoices.auth_dependencies == ("current_user",)
    assert invoices.db_sink == "parameterized_sql"
    assert invoices.risk == "clean"

    profile = endpoints["/api/profile"]
    assert profile.auth == "user"
    assert profile.db_sink == "parameterized_sql"
    assert profile.risk == "clean"

    deactivate = endpoints["/api/admin/users/{user_id}/deactivate"]
    assert deactivate.auth == "none"
    assert deactivate.risk == "high"

    search = endpoints["/api/projects/search"]
    assert search.auth == "user"
    assert search.db_sink == "sql_fstring"
    assert search.risk == "high"


def test_openapi_metadata_enriches_ast_routes():
    result = analyze_target(FIXTURE)
    endpoints = {endpoint.path: endpoint for endpoint in result.endpoints}

    health = endpoints["/api/health"]
    assert health.operation_id == "health"
    assert health.summary == "Public health check (clean negative control)"
    assert health.function_name == "health"

    operations = load_openapi(FIXTURE)
    assert ("POST", "/api/admin/users/{user_id}/deactivate") in operations


def test_analysis_is_deterministic_and_json_ready():
    first = analyze_target(FIXTURE).to_dict()
    second = analyze_target(FIXTURE).to_dict()
    assert first == second

    candidate = first["candidates"][0]
    assert set(candidate) >= {"key", "rule_id", "category", "metadata"}
    assert set(first["endpoints"][0]) >= {"method", "path", "risk", "finding_keys"}


def test_missing_target_raises_a_clear_error(tmp_path):
    try:
        analyze_target(tmp_path / "does-not-exist")
    except FileNotFoundError as exc:
        assert "Target directory does not exist" in str(exc)
    else:
        raise AssertionError("Expected FileNotFoundError")
