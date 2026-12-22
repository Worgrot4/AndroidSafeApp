import ctypes
import os
import struct
from pathlib import Path

import pytest

from androidsafe.permissions import _windows_sid, restrict_permissions


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL behavior")
@pytest.mark.parametrize("directory", [True, False], ids=["directory", "file"])
def test_windows_dacl_is_protected_and_owner_only(tmp_path: Path, directory: bool) -> None:
    """Read the actual DACL through Win32, independently of PowerShell modules."""
    from ctypes import wintypes

    path = tmp_path / "private"
    if directory:
        path.mkdir()
    else:
        path.touch()
    restrict_permissions(path, directory=directory)

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = advapi.GetNamedSecurityInfoW
    get_info.argtypes = [
        wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    get_info.restype = wintypes.DWORD
    get_control = advapi.GetSecurityDescriptorControl
    get_control.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
                           ctypes.POINTER(wintypes.DWORD)]
    get_control.restype = wintypes.BOOL
    get_ace = advapi.GetAce
    get_ace.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    get_ace.restype = wintypes.BOOL
    convert_sid = advapi.ConvertSidToStringSidW
    convert_sid.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    convert_sid.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    descriptor, dacl = ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT, DACL_SECURITY_INFORMATION: no shell or SACL access required.
    status = get_info(str(path), 1, 4, None, None, ctypes.byref(dacl), None,
                      ctypes.byref(descriptor))
    assert status == 0, f"Cannot read Windows storage DACL (error {status})"
    try:
        control, revision = wintypes.WORD(), wintypes.DWORD()
        assert get_control(descriptor, ctypes.byref(control), ctypes.byref(revision))
        assert control.value & 0x1000  # SE_DACL_PROTECTED: inheritance disabled.
        assert dacl.value  # A null DACL would grant access to everyone.
        ace_count = struct.unpack_from("<H", ctypes.string_at(dacl, 8), 4)[0]
        assert ace_count == 1
        ace = ctypes.c_void_p()
        assert get_ace(dacl, 0, ctypes.byref(ace))
        ace_type, flags, _, access_mask = struct.unpack("<BBHL", ctypes.string_at(ace, 8))
        assert ace_type == 0  # ACCESS_ALLOWED_ACE_TYPE.
        assert flags == (3 if directory else 0)  # Object/container inheritance only.
        assert access_mask == 0x1F01FF  # FILE_ALL_ACCESS.
        sid_string = ctypes.c_void_p()
        assert convert_sid(ace.value + 8, ctypes.byref(sid_string))
        try:
            assert ctypes.wstring_at(sid_string) == _windows_sid()
        finally:
            kernel.LocalFree(sid_string)
    finally:
        kernel.LocalFree(descriptor)
