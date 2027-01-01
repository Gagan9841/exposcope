"""Fingerprints and the ignore file."""

import json

import pytest

from scanner.cli import main
from scanner.core.scanner import scan

VALUE = "Zq8vN2xLp4" + "Rt7Ws1"
OTHER = "Mk3jH9dFq2" + "Wx6Bn8"


def report(tmp_path, *extra):
    out = tmp_path / "r.out"
    code = main([str(tmp_path / "build"), "--output", str(out), *extra])
    return code, json.loads(out.read_text())


@pytest.fixture
def build(tmp_path):
    directory = tmp_path / "build"
    directory.mkdir()
    (directory / "a.js").write_text(f'password="{VALUE}"')
    return directory


def test_ignore_by_fingerprint(tmp_path, build):
    _, first = report(tmp_path)
    rules = tmp_path / "rules"
    rules.write_text(f"# known\n{first['findings'][0]['evidence']['fingerprint']}\n")

    code, second = report(tmp_path, "--ignore", str(rules))
    assert (code, second["findings"], second["suppressed"]) == (0, [], 1)

    # A different secret in the same place is still reported.
    (build / "a.js").write_text(f'password="{OTHER}"')
    assert report(tmp_path, "--ignore", str(rules))[0] == 1


def test_ignore_by_path(tmp_path, build):
    rules = tmp_path / "rules"
    rules.write_text("path:*.js\n")
    assert report(tmp_path, "--ignore", str(rules))[0] == 0


def test_ignore_file_inside_the_target_is_not_used(tmp_path, build):
    (build / ".exposcopeignore").write_text("path:*\n")
    assert report(tmp_path)[0] == 1


def test_bad_rule_is_an_error(tmp_path, build):
    rules = tmp_path / "rules"
    rules.write_text("*.js\n")
    with pytest.raises(SystemExit) as error:
        main([str(build), "--ignore", str(rules)])
    assert error.value.code == 2


def test_private_keys_have_distinct_fingerprints(tmp_path):
    header = "-----BEGIN " + "PRIVATE KEY-----"
    for name, body in [("a.js", "a1B2" * 12), ("b.js", "c3D4" * 12)]:
        (tmp_path / name).write_text(f"{header}\n{body}\n")
    assert len({f.fingerprint for f in scan(str(tmp_path)).findings}) == 2


def test_google_api_key_is_informational(tmp_path):
    (tmp_path / "a.js").write_text('apiKey:"AIza' + "a1B2c3D" * 5 + '"')
    (finding,) = scan(str(tmp_path)).findings
    assert (finding.type, finding.severity.value) == ("GOOGLE_API_KEY", "info")
