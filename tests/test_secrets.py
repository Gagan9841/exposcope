"""Tests for secret and credential detectors.

Verify recognized credential formats, expected findings,
redaction behavior, and unsupported or malformed inputs.

Use synthetic test values only.
"""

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
