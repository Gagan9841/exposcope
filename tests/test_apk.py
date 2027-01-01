"""Tests for the APK extractor, using small hand-built archives."""

import struct
import zipfile

import pytest

from scanner.core.scanner import scan
from scanner.extractors.apk import ApkExtractor
from scanner.extractors.binary import strings_of

# Synthetic values, split so that other secret scanners ignore this file.
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
# 107 characters: its DEX length byte is the letter "k".
STRIPE = "sk_live_" + "a1B2c3D4e" * 11


def dex(*strings):
    header = bytearray(0x70)
    header[:8] = b"dex\n035\0"
    table = len(header)
    struct.pack_into("<II", header, 0x38, len(strings), table)
    offsets, blob = b"", b""
    start = table + 4 * len(strings)
    for text in strings:
        offsets += struct.pack("<I", start + len(blob))
        blob += bytes([len(text)]) + text.encode() + b"\0"
    return bytes(header) + offsets + blob


def pool_file(strings, utf8=True, outer=(0x0002, 12)):
    offsets, blob = b"", b""
    for text in strings:
        offsets += struct.pack("<I", len(blob))
        if utf8:
            blob += bytes([len(text), len(text)]) + text.encode() + b"\0"
        else:
            blob += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    first = 28 + len(offsets)
    pool = struct.pack(
        "<HHIIIIII",
        1,
        28,
        first + len(blob),
        len(strings),
        0,
        0x100 if utf8 else 0,
        first,
        0,
    )
    head = struct.pack("<HHI", *outer, 0).ljust(outer[1], b"\0")
    return head + pool + offsets + blob


def apk(tmp_path, members, name="app.apk"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for member, data in members.items():
            archive.writestr(member, data)
    return str(path)


def found(result):
    return sorted((f.type, f.path) for f in result.findings)


def test_dex_string_table(tmp_path):
    result = scan(apk(tmp_path, {"classes.dex": dex("hello", STRIPE)}))
    assert found(result) == [("STRIPE_LIVE_SECRET_KEY", "classes.dex")]
    assert result.complete


@pytest.mark.parametrize("utf8", [True, False])
@pytest.mark.parametrize(
    "member,outer",
    [("resources.arsc", (0x0002, 12)), ("AndroidManifest.xml", (0x0003, 8))],
)
def test_string_pools(tmp_path, utf8, member, outer):
    data = pool_file(["app_name", KEY], utf8, outer)
    result = scan(apk(tmp_path, {member: data}))
    assert found(result) == [("AWS_ACCESS_KEY_ID", member)]


def test_flutter_and_assets(tmp_path):
    members = {
        "lib/arm64-v8a/libapp.so": b"\x7fELF\0\0" + KEY.encode() + b"\0\1",
        "lib/x86_64/libapp.so": b"\x7fELF\0\0" + KEY.encode() + b"\0\1",
        "lib/arm64-v8a/libflutter.so": KEY,
        "assets/flutter_assets/.env": f"KEY={KEY}",
        "assets/settings": f"KEY={KEY}",
        "assets/font.bin": b"\0\1\2" + KEY.encode(),
        "res/icon.png": b"\x89PNG",
    }

    result = scan(apk(tmp_path, members))

    assert [path for _, path in found(result)] == [
        "assets/flutter_assets/.env",
        "assets/settings",
        "lib/arm64-v8a/libapp.so",
    ]
    assert sorted(result.skipped) == [
        "assets/font.bin",
        "lib/arm64-v8a/libflutter.so",
        "lib/x86_64/libapp.so",
        "res/icon.png",
    ]


def test_aab_layout(tmp_path):
    members = {"base/dex/classes.dex": dex(KEY)}
    assert len(scan(apk(tmp_path, members, "app.aab")).findings) == 1


def test_broken_string_table_falls_back(tmp_path):
    data = b"dex\n035\0" + b"\xff" * 0x68 + b"\0" + KEY.encode()
    assert KEY in strings_of(data)


def test_key_header_is_not_paired_with_the_next_string(tmp_path):
    header = "-----BEGIN " + "PRIVATE KEY-----"
    members = {"classes.dex": dex(header, "Lcom/google/android/gms/internal/abcdef;")}
    (finding,) = scan(apk(tmp_path, members)).findings
    assert finding.severity.value == "low"


@pytest.mark.parametrize("limits", [{"max_member_bytes": 50}, {"max_total_bytes": 50}])
def test_size_limits(tmp_path, limits):
    target = apk(tmp_path, {"assets/a.txt": "x" * 100})
    assert not scan(target, ApkExtractor(**limits)).complete


def test_not_a_zip(tmp_path):
    (tmp_path / "bad.apk").write_text("nope")
    result = scan(str(tmp_path / "bad.apk"))
    assert "Cannot open archive" in result.errors[0]
    assert not result.complete
