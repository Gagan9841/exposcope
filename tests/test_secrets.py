"""Tests for secret and credential detectors.

Verify recognized credential formats, expected findings,
redaction behavior, and unsupported or malformed inputs.

Use synthetic test values only.
"""

import base64
import json

import pytest

from scanner.cli import main
from scanner.core.scanner import scan
from scanner.extractors.local import LocalExtractor

# Synthetic values, split so that other secret scanners ignore this file.
VALUE = "Zq8vN2xLp4" + "Rt7Ws1"
KEY_1 = "AKIA" + "ABCDEFGHIJKLMNOP"
KEY_2 = "AKIA" + "QRSTUVWXYZ234567"


def run(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return scan(str(tmp_path))


def types(result):
    return [f.type for f in result.findings]


@pytest.mark.parametrize(
    "name,text",
    [
        ("config.json", json.dumps({"apiKey": VALUE})),
        ("a.js", f'const dbPassword = "{VALUE}";'),
        ("a.js", f"STRIPE_API_KEY='{VALUE}'"),
        ("a.js", 'JSON.parse("{\\"client_secret\\":\\"' + VALUE + '\\"}")'),
    ],
)
def test_generic_assignment(tmp_path, name, text):
    assert types(run(tmp_path, name, text)) == ["GENERIC_SECRET_ASSIGNMENT"]


def test_secret_inside_source_map(tmp_path):
    source_map = {
        "version": 3,
        "sources": ["src/a.js"],
        "sourcesContent": [f'// one\nconst password = "{VALUE}";\n'],
    }
    result = run(tmp_path, "app.js.map", json.dumps(source_map))
    (finding,) = result.findings
    assert (finding.path, finding.line) == ("app.js.map!src/a.js", 2)
    assert result.files_scanned == 1


def test_malformed_source_map_is_still_scanned(tmp_path):
    result = run(tmp_path, "bad.map", f'password="{VALUE}" {{')
    assert len(result.findings) == 1


def test_two_keys_on_one_line(tmp_path):
    result = run(tmp_path, "min.js", f'a="{KEY_1}";b="{KEY_2}";')
    assert types(result) == ["AWS_ACCESS_KEY_ID"] * 2


def test_specific_detector_wins_over_generic(tmp_path):
    result = run(tmp_path, "a.js", f'apiKey="{KEY_1}"')
    assert types(result) == ["AWS_ACCESS_KEY_ID"]


def test_report_and_output_are_redacted(tmp_path, capsys):
    build = tmp_path / "build"
    build.mkdir()
    (build / "a.js").write_text(f'password="{VALUE}";k="{KEY_1}"')
    report = tmp_path / "report.json"

    assert main([str(build), "--output", str(report)]) == 1

    everything = report.read_text() + capsys.readouterr().out
    assert VALUE not in everything
    assert KEY_1 not in everything


def test_clean_build_exits_0(tmp_path):
    (tmp_path / "a.js").write_text("const x = 1;")
    assert main([str(tmp_path), "--output", str(tmp_path / "r.out")]) == 0


@pytest.mark.parametrize("target", ["missing", "empty", "http://127.0.0.1:1"])
def test_nothing_scanned_exits_2(tmp_path, monkeypatch, target):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "empty").mkdir()
    assert main([target]) == 2


def test_skipped_files_make_the_scan_incomplete(tmp_path):
    outside = tmp_path / "outside.js"
    outside.write_text(f'password="{VALUE}"')
    build = tmp_path / "build"
    build.mkdir()
    (build / "link.js").symlink_to(outside)
    (build / "big.js").write_text("x" * 100)
    (build / "ok.js").write_text("1")

    result = scan(str(build), LocalExtractor(max_file_bytes=50))

    assert result.findings == []
    assert len(result.errors) == 2
    assert not result.complete


def jwt(**claims):
    def part(data):
        raw = json.dumps(data).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{part({'alg': 'HS256'})}.{part(claims)}.{'s' * 20}"


BODY = "a1B2c3D4e5" * 4
PEM = "-----BEGIN " + "PRIVATE KEY-----"


@pytest.mark.parametrize(
    "token,kind,severity",
    [
        ("ghp_" + BODY, "GITHUB_TOKEN", "high"),
        ("github_pat_" + BODY, "GITHUB_TOKEN", "high"),
        ("sk_live_" + BODY, "STRIPE_LIVE_SECRET_KEY", "critical"),
        ("rk_test_" + BODY, "STRIPE_TEST_SECRET_KEY", "low"),
        (
            jwt(role="service_role", iss="supabase"),
            "SUPABASE_SERVICE_ROLE_KEY",
            "critical",
        ),
        (jwt(role="anon", iss="supabase"), "SUPABASE_ANON_KEY", "info"),
        (jwt(sub="1", exp=1), "EXPIRED_JWT", "low"),
        (jwt(sub="1234567"), "JWT", "medium"),
    ],
)
def test_token_formats(tmp_path, token, kind, severity):
    # Assigned to a credential name to check the generic duplicate is dropped.
    result = run(tmp_path, "a.js", f'apiKey:"{token}"')
    assert [(f.type, f.severity.value) for f in result.findings] == [(kind, severity)]


@pytest.mark.parametrize(
    "text",
    [
        f"{PEM}\n{BODY}\n{BODY}\n",
        f'const k="{PEM}\\n{BODY}\\n";',
    ],
)
def test_private_key_with_material_is_critical(tmp_path, text):
    (finding,) = run(tmp_path, "a.js", text).findings
    assert (finding.type, finding.severity.value) == ("PRIVATE_KEY", "critical")
    assert finding.line == 1


def test_private_key_header_alone_is_low(tmp_path):
    (finding,) = run(tmp_path, "a.js", f'if(s.startsWith("{PEM}"))parse(s)').findings
    assert finding.severity.value == "low"


def test_info_findings_do_not_fail_the_build(tmp_path):
    (tmp_path / "a.js").write_text(f'k="{jwt(role="anon", iss="supabase")}"')
    assert main([str(tmp_path), "--output", str(tmp_path / "r.out")]) == 0


def test_unsupported_files_are_listed(tmp_path):
    (tmp_path / "a.js").write_text("1")
    (tmp_path / "logo.png").write_bytes(b"x")
    (tmp_path / ".env.production").write_text(f"KEY={KEY_1}")

    result = scan(str(tmp_path))

    assert result.skipped == ["logo.png"]
    assert [f.path for f in result.findings] == [".env.production"]
    assert result.complete
