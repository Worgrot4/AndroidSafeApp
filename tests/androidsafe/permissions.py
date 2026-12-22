"""Owner-only permissions: POSIX modes or a protected Windows DACL."""

import csv
import ctypes
import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def _windows_sid() -> str:
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
    )
    fields = next(csv.reader([result.stdout.decode("utf-8", errors="replace").strip()]))
    sid = fields[-1]
    if not re.fullmatch(r"S-1-[0-9-]+", sid):
        raise OSError("Cannot identify the storage owner's Windows SID")
    return sid


def restrict_permissions(path: Path, *, directory: bool) -> None:
    """Replace access permissions; fail closed if the filesystem cannot enforce them."""
    if os.name == "posix":
        path.chmod(0o700 if directory else 0o600)
        return
    if os.name != "nt":
        raise OSError("Private storage requires POSIX permissions or Windows ACLs")
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                        ctypes.POINTER(wintypes.ULONG)]
    convert.restype = wintypes.BOOL
    get_dacl = advapi.GetSecurityDescriptorDacl
    get_dacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL),
                         ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    get_dacl.restype = wintypes.BOOL
    set_info = advapi.SetNamedSecurityInfoW
    set_info.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
                         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    set_info.restype = wintypes.DWORD
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    descriptor = ctypes.c_void_p()
    flags = "OICI" if directory else ""
    # A protected DACL replaces inherited/explicit grants with the current SID only.
    sddl = f"D:P(A;{flags};FA;;;{_windows_sid()})"
    if not convert(sddl, 1, ctypes.byref(descriptor), None):
        raise OSError("Cannot construct private Windows permissions")
    try:
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl = ctypes.c_void_p()
        if not get_dacl(descriptor, ctypes.byref(present), ctypes.byref(dacl),
                        ctypes.byref(defaulted)) or not present:
            raise OSError("Cannot read private Windows permissions")
        # SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION.
        if set_info(str(path), 1, 0x80000004, None, None, dacl, None):
            raise OSError("Cannot enforce private Windows permissions")
    finally:
        kernel.LocalFree(descriptor)
