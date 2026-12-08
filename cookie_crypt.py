"""Session cookies at rest (S2): DPAPI on Windows, owner-only file permissions elsewhere.

protect(text) -> "dpapi:<base64>" on Windows (CurrentUser scope: only this Windows account can read it);
elsewhere the text unchanged (the files are chmod 600 instead, see README). unprotect() reads both forms, so
plaintext written by an earlier version still reads.
"""
import base64
import os

PREFIX = "dpapi:"

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32")
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _UI_FORBIDDEN = 0x1          # CRYPTPROTECT_UI_FORBIDDEN

    def _call(fn, data):
        buf = ctypes.create_string_buffer(data, len(data))
        src, out = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), _Blob()
        if not fn(ctypes.byref(src), None, None, None, None, _UI_FORBIDDEN, ctypes.byref(out)):
            raise OSError(ctypes.get_last_error(), "DPAPI call failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(out.pbData)

    def _protect(data):
        return _call(_crypt32.CryptProtectData, data)

    def _unprotect(data):
        return _call(_crypt32.CryptUnprotectData, data)

    ENCRYPTS = True
else:
    ENCRYPTS = False


def protect(text):
    if not ENCRYPTS:
        return text
    return PREFIX + base64.b64encode(_protect(text.encode("utf-8"))).decode("ascii")


def unprotect(text):
    if text is None or not text.startswith(PREFIX):
        return text                  # plaintext (an earlier version, or not Windows)
    if not ENCRYPTS:
        raise OSError("this value was encrypted with Windows DPAPI and can only be read there")
    return _unprotect(base64.b64decode(text[len(PREFIX):])).decode("utf-8")


def owner_only(path):
    """chmod 600 where there is no DPAPI (no-op on Windows, where the user profile ACLs apply)."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
