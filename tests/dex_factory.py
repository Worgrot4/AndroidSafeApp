"""Construct tiny synthetic DEX files for parser conformance, never classifier evaluation."""

import hashlib
import struct
import zlib


def uleb(value: int) -> bytes:
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def make_dex(
    crypto_sites: int = 2, *, bad_opcode: bool = False, orphan_code: bool = False,
) -> bytes:
    # One defined static method invokes an external crypto reference repeatedly.
    strings = sorted(["Lfixture/Test;", "Ljava/lang/Object;", "Ljavax/crypto/Cipher;",
                      "V", "run", "getInstance", "ab" * 16])
    index = {value: i for i, value in enumerate(strings)}
    types = sorted(["Lfixture/Test;", "Ljava/lang/Object;", "Ljavax/crypto/Cipher;", "V"],
                   key=index.__getitem__)
    type_index = {value: i for i, value in enumerate(types)}
    string_off = 112
    type_off = string_off + len(strings) * 4
    proto_off = type_off + len(types) * 4
    method_off = proto_off + 12
    class_off = method_off + 16
    data_off = class_off + 32
    data = bytearray()
    string_offsets = []
    for value in strings:
        string_offsets.append(data_off + len(data))
        data.extend(uleb(len(value)) + value.encode("ascii") + b"\0")
    while (data_off + len(data)) % 4:
        data.append(0)
    code_off = data_off + len(data)
    instructions = b"\x71\0\x01\0\0\0" * crypto_sites + b"\x0e\0"
    if bad_opcode:
        instructions = b"\x3e\0" + instructions[2:]
    data.extend(struct.pack("<4H2I", 0, 0, 0, 0, 0, len(instructions) // 2) + instructions)
    class_data_off = data_off + len(data)
    access_flags = 0x109 if orphan_code else 9
    data.extend(b"\0\0\x01\0" + uleb(0) + uleb(access_flags)
                + uleb(0 if orphan_code else code_off))
    while (data_off + len(data)) % 4:
        data.append(0)
    map_off = data_off + len(data)
    maps = [
        (0x0000, 1, 0), (0x0001, len(strings), string_off),
        (0x0002, len(types), type_off), (0x0003, 1, proto_off),
        (0x0005, 2, method_off), (0x0006, 1, class_off),
        (0x2002, len(strings), data_off), (0x2001, 1, code_off),
        (0x2000, 1, class_data_off), (0x1000, 1, map_off),
    ]
    data.extend(struct.pack("<I", len(maps)))
    for kind, size, offset in maps:
        data.extend(struct.pack("<HHII", kind, 0, size, offset))
    raw = bytearray(b"dex\n035\0" + b"\0" * 24)
    raw.extend(struct.pack("<20I", data_off + len(data), 112, 0x12345678, 0, 0, map_off,
                           len(strings), string_off, len(types), type_off, 1, proto_off,
                           0, 0, 2, method_off, 1, class_off, len(data), data_off))
    raw.extend(struct.pack(f"<{len(strings)}I", *string_offsets))
    raw.extend(struct.pack(f"<{len(types)}I", *(index[value] for value in types)))
    raw.extend(struct.pack("<3I", index["V"], type_index["V"], 0))
    raw.extend(struct.pack("<HHI", type_index["Lfixture/Test;"], 0, index["run"]))
    raw.extend(struct.pack("<HHI", type_index["Ljavax/crypto/Cipher;"], 0, index["getInstance"]))
    raw.extend(struct.pack("<8I", type_index["Lfixture/Test;"], 1,
                           type_index["Ljava/lang/Object;"], 0, 0xFFFFFFFF, 0,
                           class_data_off, 0))
    raw.extend(data)
    raw[12:32] = hashlib.sha1(raw[32:]).digest()
    struct.pack_into("<I", raw, 8, zlib.adler32(raw[12:]))
    return bytes(raw)
