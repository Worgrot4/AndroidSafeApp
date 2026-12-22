"""Contract 1.0.0 extraction. APK/DEX parsing runs in the local worker."""

import hashlib
import re
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

from androidsafe.feature_schema import API_COUNT_FEATURES, PERMISSION_FEATURES, ExtractedVector

DEX_NAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex")
LONG_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){16,}")
ANDROID_NAME = "{http://schemas.android.com/apk/res/android}name"
REFLECTION_METHODS = frozenset({
    "forName", "getMethod", "getMethods", "getDeclaredMethod", "getDeclaredMethods",
    "getField", "getFields", "getDeclaredField", "getDeclaredFields", "getConstructor",
    "getConstructors", "getDeclaredConstructor", "getDeclaredConstructors", "newInstance",
})
LOADERS = frozenset({
    "Ldalvik/system/BaseDexClassLoader;", "Ldalvik/system/DexClassLoader;",
    "Ldalvik/system/PathClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;",
})
CRYPTO_TYPES = frozenset({
    "Ljava/security/MessageDigest;", "Ljava/security/Signature;", "Ljava/security/KeyFactory;",
    "Ljava/security/KeyPairGenerator;", "Ljava/security/KeyStore;", "Ljava/security/SecureRandom;",
})
INVOKES = frozenset((*range(0x6E, 0x73), *range(0x74, 0x79)))


class ExtractionError(ValueError):
    """A source is invalid or incomplete; no vector may be emitted."""


def manifest_features(xml: bytes) -> dict[str, int]:
    """Inspect direct XML elements, preserving duplicates and namespace distinctions."""
    from defusedxml.ElementTree import fromstring

    root = fromstring(xml, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    applications = root.findall("application")
    if root.tag != "manifest" or len(applications) != 1:
        raise ExtractionError("manifest_structure")
    permissions = {
        child.get(ANDROID_NAME) for child in root
        if child.tag in {"uses-permission", "uses-permission-sdk-23"}
    }
    values = {
        name: int("android.permission." + name.removeprefix("permission_").upper() in permissions)
        for name in PERMISSION_FEATURES
    }
    for component in ("activity", "service", "receiver", "provider"):
        values[f"manifest_{component}_count"] = len(applications[0].findall(component))
    return values


def api_categories(owner: str, name: str, prototype: str) -> tuple[str, ...]:
    """Exact declaring-reference matching, without call-target inference."""
    matches = []
    if owner.startswith("Ljava/lang/reflect/") or (
        owner == "Ljava/lang/Class;" and name in REFLECTION_METHODS
    ):
        matches.append("api_reflection_count")
    if owner in LOADERS or (owner, name) in {
        ("Ljava/lang/ClassLoader;", "loadClass"), ("Ldalvik/system/DexFile;", "loadDex"),
    }:
        matches.append("api_dynamic_loading_count")
    if owner.startswith("Ljavax/crypto/") or owner in CRYPTO_TYPES:
        matches.append("api_crypto_count")
    if owner in {"Ljava/lang/System;", "Ljava/lang/Runtime;"} and name in {
        "load", "loadLibrary",
    } and prototype == "(Ljava/lang/String;)V":
        matches.append("api_native_call_count")
    return tuple(matches)


def inspect_dex(raw: bytes) -> tuple[Counter, set[str], dict]:
    """Fully walk every defined code item; reject parser truncation and invalid opcodes."""
    # Androguard can accept trailing bytes and does not verify these checksums itself.
    import struct
    import zlib

    from androguard.core import mutf8
    from androguard.core.dex import DEX

    if (
        len(raw) < 112 or raw[:8] not in {b"dex\n035\0", b"dex\n037\0", b"dex\n038\0",
                                           b"dex\n039\0", b"dex\n040\0"}
        or struct.unpack_from("<I", raw, 32)[0] != len(raw)
        or struct.unpack_from("<I", raw, 36)[0] != 112
        or struct.unpack_from("<I", raw, 40)[0] != 0x12345678
        or raw[12:32] != hashlib.sha1(raw[32:]).digest()
        or struct.unpack_from("<I", raw, 8)[0] != zlib.adler32(raw[12:])
    ):
        raise ExtractionError("dex_header")
    dex = DEX(raw)
    counts = Counter({key: 0 for key in API_COUNT_FEATURES[:-1]})
    # Read the indexed string pool strictly: Androguard substitutes printable
    # sentinels for some decode failures, which must not silently become zeros.
    string_count, string_offset = struct.unpack_from("<II", raw, 56)
    if string_offset + string_count * 4 > len(raw):
        raise ExtractionError("dex_string_table")
    strings = set()
    for number in range(string_count):
        start = struct.unpack_from("<I", raw, string_offset + number * 4)[0]
        size = 0
        for shift in range(0, 35, 7):
            value = raw[start]
            start += 1
            size |= (value & 127) << shift
            if not value & 128:
                break
        else:
            raise ExtractionError("dex_string_length")
        end = raw.index(b"\0", start)
        decoded = mutf8.decode(raw[start:end])
        if len(decoded.encode("utf-16-le", errors="surrogatepass")) // 2 != size:
            raise ExtractionError("dex_string_length")
        if LONG_HEX.fullmatch(decoded):
            strings.add(decoded)
    seen = set()
    instructions = 0
    methods = 0
    classes = list(dex.get_classes())
    if len(classes) != struct.unpack_from("<I", raw, 96)[0]:
        raise ExtractionError("dex_classes")
    code_table = dex.get_codes_item()
    code_items = code_table.get_obj() if code_table is not None else []
    offsets = {code.get_off() for code in code_items}
    for cls in classes:
        for method in cls.get_methods():
            methods += 1
            offset = method.get_code_off()
            if offset and (offset not in offsets or method.get_code() is None):
                raise ExtractionError("dex_missing_code")
    # Include every mapped code item, even if no method references it. Shared
    # method bodies contribute once per offset within this DEX.
    for code in code_items:
        offset = code.get_off()
        if offset in seen:
            continue
        seen.add(offset)
        consumed = 0
        for instruction in code.get_bc().get_instructions():
            length = instruction.get_length()
            if length <= 0 or instruction.get_name() == "AG:invalid_instruction":
                raise ExtractionError("dex_instruction")
            consumed += length
            instructions += 1
            if instruction.get_op_value() in INVOKES:
                reference = instruction.get_ref_kind()
                if not 0 <= reference < struct.unpack_from("<I", raw, 88)[0]:
                    raise ExtractionError("dex_method_reference")
                owner, name, descriptor = dex.get_cm_method(reference)
                # Androguard returns [parameter descriptor, return descriptor].
                prototype = "".join(descriptor).replace(" ", "")
                if any("AG:" in part for part in (owner, name, prototype)):
                    raise ExtractionError("dex_method_reference")
                counts.update(api_categories(owner, name, prototype))
        if consumed != code.get_insns_size() * 2:
            raise ExtractionError("dex_truncated_code")
    return counts, strings, {
        "sha256": hashlib.sha256(raw).hexdigest(), "classes": len(classes),
        "methods": methods, "code_items": len(seen), "instructions": instructions,
        "api_counts": dict(counts),
    }


def extract_apk(apk: Path, apktool_manifest: bytes | None = None) -> dict:
    """Extract scoped sources, optionally cross-checking APKTool-decoded XML."""
    from androguard.core.axml import AXMLPrinter

    with ZipFile(apk) as archive:
        raw_manifest = archive.read("AndroidManifest.xml")
        if raw_manifest.lstrip().startswith(b"<"):
            xml = raw_manifest
        else:
            printer = AXMLPrinter(raw_manifest)
            if not printer.is_valid() or printer.is_packed():
                raise ExtractionError("manifest_decode")
            xml = printer.get_xml()
        values = manifest_features(xml)
        if apktool_manifest is not None and values != manifest_features(apktool_manifest):
            raise ExtractionError("manifest_parser_disagreement")
        counts = Counter({key: 0 for key in API_COUNT_FEATURES[:-1]})
        strings = set()
        dex_outputs = []
        native = 0
        for entry in archive.infolist():
            if DEX_NAME.fullmatch(entry.filename):
                current, hex_strings, summary = inspect_dex(archive.read(entry))
                counts.update(current)
                strings.update(hex_strings)
                dex_outputs.append({"name": entry.filename, **summary})
            parts = entry.filename.split("/")
            if (
                len(parts) == 3 and parts[0] == "lib" and parts[1]
                and len(parts[2]) > 3 and parts[2].endswith(".so") and not entry.is_dir()
            ):
                with archive.open(entry) as stream:
                    native |= int(stream.read(4) == b"\x7fELF")
        values.update(counts)
        values["obfuscated_string_count"] = len(strings)
        values["has_native_library"] = native
    vector = ExtractedVector.from_mapping(values)
    import json

    result = {
        "vector": json.loads(vector.to_json()),
        "manifest_xml": xml.decode("utf-8"),
        "dex": dex_outputs,
    }
    if apktool_manifest is not None:
        result["apktool_manifest_xml"] = apktool_manifest.decode("utf-8")
    return result
