"""Synthetic parser conformance only; no malware labels or performance claims."""

import json
from pathlib import Path
from zipfile import ZipFile

import pytest
from androguard.core.dex import InvalidInstruction
from axml_factory import make_axml
from defusedxml.common import DefusedXmlException
from dex_factory import make_dex

from androidsafe.extractor import (
    DEX_NAME,
    ExtractionError,
    api_categories,
    extract_apk,
    inspect_dex,
    manifest_features,
)

XML = b'''<manifest xmlns:android="http://schemas.android.com/apk/res/android">
<uses-permission android:name="android.permission.INTERNET"/>
<uses-permission-sdk-23 android:name="android.permission.ACCESS_NETWORK_STATE"/>
<application><activity/><provider/></application></manifest>'''


def test_real_dex_parser_counts_sites_and_unused_strings() -> None:
    counts, strings, summary = inspect_dex(make_dex())
    assert counts["api_crypto_count"] == 2
    assert strings == {"ab" * 16}
    assert summary["classes"] == summary["methods"] == summary["code_items"] == 1
    assert summary["instructions"] == 3


def test_unreferenced_code_items_are_still_scoped() -> None:
    counts, _, summary = inspect_dex(make_dex(orphan_code=True))
    assert counts["api_crypto_count"] == 2
    assert summary["code_items"] == 1
    assert summary["instructions"] == 3


@pytest.mark.parametrize("manifest", [XML, make_axml()])
def test_golden_vector_conformance(tmp_path: Path, manifest: bytes) -> None:
    # No matching hex string in this variant; both invoke sites remain identical.
    import hashlib
    import struct
    import zlib

    raw = bytearray(make_dex().replace(b"ab" * 16, b"xy" * 16))
    raw[12:32] = hashlib.sha1(raw[32:]).digest()
    struct.pack_into("<I", raw, 8, zlib.adler32(raw[12:]))
    apk = tmp_path / "synthetic.apk"
    with ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", raw)
    result = extract_apk(apk, XML)
    golden = json.loads((Path(__file__).parent / "fixtures/feature_contract/golden-1.0.0.json")
                        .read_text())
    assert result["vector"] == golden["valid_examples"][0]["vector"]


def test_multidex_deduplicates_strings_but_counts_sites_per_entry(tmp_path: Path) -> None:
    apk = tmp_path / "synthetic.apk"
    with ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", XML)
        archive.writestr("classes.dex", make_dex())
        archive.writestr("classes2.dex", make_dex())
        archive.writestr("assets/classes.dex", b"ignored")
        archive.writestr("classes1.dex", b"ignored")
        archive.writestr("lib/test/library.so", b"\x7fELF")
    result = extract_apk(apk, XML)
    values = dict(zip(result["vector"]["feature_names"], result["vector"]["values"], strict=True))
    assert values["api_crypto_count"] == 4
    assert values["obfuscated_string_count"] == values["has_native_library"] == 1
    assert len(result["dex"]) == 2


@pytest.mark.parametrize("raw", [b"not dex", make_dex()[:-1], make_dex(bad_opcode=True)])
def test_malformed_dex_never_produces_counts(raw: bytes) -> None:
    with pytest.raises((ExtractionError, InvalidInstruction)):
        inspect_dex(raw)


def test_dex_signature_mismatch_rejected_even_with_valid_adler_checksum() -> None:
    import struct
    import zlib

    raw = bytearray(make_dex())
    raw[12] ^= 1
    struct.pack_into("<I", raw, 8, zlib.adler32(raw[12:]))
    with pytest.raises(ExtractionError, match="dex_header"):
        inspect_dex(bytes(raw))


def test_manifest_direct_children_namespaces_and_duplicates() -> None:
    xml = b'''<manifest xmlns:a="http://schemas.android.com/apk/res/android" xmlns:x="other">
    <uses-permission a:name="android.permission.READ_SMS"/>
    <uses-permission a:name="android.permission.READ_SMS"/>
    <permission a:name="android.permission.SEND_SMS"/>
    <application><activity/><activity/><activity-alias/><x:activity/>
    <service><receiver/></service></application></manifest>'''
    values = manifest_features(xml)
    assert values["permission_read_sms"] == 1
    assert values["permission_send_sms"] == 0
    assert values["manifest_activity_count"] == 2
    assert values["manifest_service_count"] == 1
    assert values["manifest_receiver_count"] == 0


@pytest.mark.parametrize("xml", [
    b"<manifest/>", b"<manifest><application/><application/></manifest>",
    b'<!DOCTYPE manifest [<!ENTITY x "x">]><manifest/>',
])
def test_invalid_manifest_rejected(xml: bytes) -> None:
    with pytest.raises((ExtractionError, DefusedXmlException)):
        manifest_features(xml)


@pytest.mark.parametrize(("owner", "name", "proto", "expected"), [
    ("Ljava/lang/Class;", "forName", "()V", ("api_reflection_count",)),
    ("Ljava/lang/Class;", "getName", "()V", ()),
    ("Ldalvik/system/DexClassLoader;", "<init>", "()V", ("api_dynamic_loading_count",)),
    ("Ljava/lang/System;", "load", "(Ljava/lang/String;)V", ("api_native_call_count",)),
    ("Ljava/lang/System;", "load", "(I)V", ()),
    ("Ljava/security/SecureRandom;", "nextInt", "()I", ("api_crypto_count",)),
    ("Lexample/Subclass;", "loadClass", "()V", ()),
])
def test_exact_api_references(owner: str, name: str, proto: str, expected: tuple) -> None:
    assert api_categories(owner, name, proto) == expected


def test_parser_disagreement_rejected(tmp_path: Path) -> None:
    apk = tmp_path / "synthetic.apk"
    with ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", XML)
    with pytest.raises(ExtractionError, match="disagreement"):
        extract_apk(apk, b"<manifest><application/></manifest>")


@pytest.mark.parametrize("name", ["classes.dex", "classes2.dex", "classes10.dex", "classes99.dex"])
def test_scoped_dex_names(name: str) -> None:
    assert DEX_NAME.fullmatch(name)
