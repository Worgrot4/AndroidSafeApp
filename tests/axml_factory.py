"""Minimal binary Android XML, generated from known constants for parser tests."""

import struct


def make_axml() -> bytes:
    strings = ["android", "http://schemas.android.com/apk/res/android", "manifest",
               "uses-permission", "name", "android.permission.INTERNET",
               "android.permission.ACCESS_NETWORK_STATE", "application", "activity", "provider"]
    indexes = {value: i for i, value in enumerate(strings)}
    string_data = bytearray()
    offsets = []
    for value in strings:
        offsets.append(len(string_data))
        encoded = value.encode("utf-8")
        string_data.extend(bytes([len(value), len(encoded)]) + encoded + b"\0")
    while len(string_data) % 4:
        string_data.append(0)
    pool_size = 28 + len(strings) * 4 + len(string_data)
    chunks = [struct.pack("<HH6I", 1, 28, pool_size, len(strings), 0, 0x100,
                          28 + len(strings) * 4, 0)
              + struct.pack(f"<{len(strings)}I", *offsets) + string_data]

    def node(kind: int, content: bytes) -> bytes:
        return struct.pack("<HHIII", kind, 16, 16 + len(content), 1, 0xFFFFFFFF) + content

    chunks.append(node(0x100, struct.pack("<II", 0, 1)))

    def start(name: str, permission: str | None = None) -> None:
        attribute = b""
        if permission:
            value = indexes[permission]
            attribute = struct.pack("<IIIHBBI", 1, indexes["name"], value, 8, 0, 3, value)
        chunks.append(node(0x102, struct.pack("<II6H", 0xFFFFFFFF, indexes[name],
                                             20, 20, int(bool(permission)), 0, 0, 0) + attribute))

    def end(name: str) -> None:
        chunks.append(node(0x103, struct.pack("<II", 0xFFFFFFFF, indexes[name])))

    start("manifest")
    for permission in strings[5:7]:
        start("uses-permission", permission)
        end("uses-permission")
    start("application")
    for name in ("activity", "provider"):
        start(name)
        end(name)
    end("application")
    end("manifest")
    chunks.append(node(0x101, struct.pack("<II", 0, 1)))
    body = b"".join(chunks)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body
