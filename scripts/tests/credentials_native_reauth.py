#!/usr/bin/env python3
"""Tart-only synthetic Keychain fixture. Reauthorization is not exercised."""

from __future__ import annotations

import argparse
import ctypes as c
import json
import os
import re
import runpy
import secrets
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "scripts/upgrade-tests/macos-overlay/guest_trial.py"
verify_disposable_tart_runner = runpy.run_path(str(GUARD))["verify_disposable_tart_runner"]
ERR_SEC_ITEM_NOT_FOUND = -25300


class FixtureError(Exception):
    pass


def api(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype = result
    fn.argtypes = args
    return fn


def check(operation: str, status: int) -> None:
    if status != 0:
        raise FixtureError(f"{operation} failed ({status})")


SECURITY_RESOURCES = "/System/Library/Frameworks/Security.framework/Versions/A/Resources"


def runtime_bundle() -> str | None:
    """Return the already-running interpreter's bundle, if it has one.

    The legacy add call derives the caller's trusted-application identity from
    its own bundle's code signature. Reading that bundle is not keychain data.
    """
    libc = c.CDLL("/usr/lib/libSystem.B.dylib")
    size = c.c_uint32(4096)
    buffer = c.create_string_buffer(4096)
    getpath = api(libc, "_NSGetExecutablePath", c.c_int, c.c_char_p,
                  c.POINTER(c.c_uint32))
    if getpath(buffer, c.byref(size)) != 0:
        return None
    return next((str(parent) for parent in Path(os.fsdecode(buffer.value)).parents
                 if parent.suffix == ".app"), None)


def profile(work: Path, runtime: str | None = None) -> str:
    # The legacy add call can fall back if its handle stops resolving. Deny
    # reads of file contents and all filesystem writes outside this private root.
    # SecKeychainCreate still initializes the legacy CSP from Security's own
    # read-only module descriptors; denying those reads returns 100022
    # (errSecErrnoBase + EINVAL) before any file is created. The add call then
    # reads the running interpreter bundle to establish its trusted-application
    # identity; both allowances are read-only and touch no keychain store.
    runtime_rule = (f"\n        (allow file-read-data (subpath {json.dumps(runtime)}))"
                    if runtime else "")
    return f'''(version 1)
        (allow default)
        (deny network*)
        (deny file-read-data file-write*)
        (allow file-read-data file-write* (subpath {json.dumps(str(work))}))
        (allow file-read-data (subpath {json.dumps(SECURITY_RESOURCES)})){runtime_rule}'''


def confine(work: Path) -> None:
    libc = c.CDLL("/usr/lib/libSystem.B.dylib")
    init = api(libc, "sandbox_init", c.c_int, c.c_char_p, c.c_uint64, c.POINTER(c.c_void_p))
    free = api(libc, "sandbox_free_error", None, c.c_void_p)
    error = c.c_void_p()
    try:
        check("private file sandbox",
              init(profile(work, runtime_bundle()).encode(), 0, c.byref(error)))
    finally:
        if error:
            free(error)


def verify_owner(copy_keychain, release, item: c.c_void_p, keychain: c.c_void_p) -> None:
    if not item or not keychain:
        raise FixtureError("missing item or keychain reference")
    owner = c.c_void_p()
    try:
        check("copy item owner", copy_keychain(item, c.byref(owner)))
        if owner.value != keychain.value:
            raise FixtureError("item is not in the pinned fixture keychain")
    finally:
        if owner:
            release(owner)


def fixture(resources: ExitStack) -> dict[str, str]:
    if os.environ.get("ALLOTO_NATIVE_CREDENTIAL_TEST") != "1":
        raise FixtureError("set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only for a disposable Tart job")
    try:
        witness = verify_disposable_tart_runner()
    except Exception:
        raise FixtureError("the per-run Tart guard rejected this environment") from None
    if Path(witness["source_root"]) != ROOT:
        raise FixtureError("fixture is not running from the Tart job source tree")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", witness["source_commit"]):
        raise FixtureError("invalid Tart source commit")
    work = Path(resources.enter_context(tempfile.TemporaryDirectory(
        prefix="alloto-keychain-fixture-", dir="/private/tmp")))
    security = c.CDLL("/System/Library/Frameworks/Security.framework/Security")
    cf = c.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    ref, uint, text, boolean = c.c_void_p, c.c_uint32, c.c_char_p, c.c_ubyte
    ref_out, uint_out = c.POINTER(ref), c.POINTER(uint)
    release = api(cf, "CFRelease", None, ref)

    def sec(name, *args):
        return api(security, "SecKeychain" + name, c.c_int32, *args)

    disable_ui = sec("SetUserInteractionAllowed", boolean)
    create = sec("Create", text, uint, text, boolean, ref, ref_out)
    path_of = sec("GetPath", ref, uint_out, ref)
    unlock = sec("Unlock", ref, uint, text, boolean)
    add = sec("AddGenericPassword", ref, uint, text, uint, text, uint, text, ref_out)
    find = sec("FindGenericPassword", ref, uint, text, uint, text, uint_out, ref_out, ref_out)
    copy_keychain = sec("ItemCopyKeychain", ref, ref_out)
    read = sec("ItemCopyContent", ref, ref, ref, uint_out, ref_out)
    free = sec("ItemFreeContent", ref, ref)
    remove = sec("ItemDelete", ref)

    service = b"alloto-test-only." + secrets.token_hex(16).encode()
    account = b"synthetic-only"
    password = secrets.token_hex(32).encode()
    payload = b"not-an-api-key." + secrets.token_hex(16).encode()
    keychain, created, found, data = ref(), ref(), ref(), ref()
    path = work / "fixture.keychain-db"
    path_bytes = os.fsencode(path)
    confine(work)
    check("disable Keychain UI", disable_ui(0))
    try:
        # Private name/location: never create or select a login/System keychain.
        check("create private keychain", create(path_bytes, len(password), password, 0, None,
                                               c.byref(keychain)))
        if not keychain:
            raise FixtureError("no private keychain handle")
        actual = c.create_string_buffer(4096)
        size = uint(len(actual))
        check("get pinned path", path_of(keychain, c.byref(size), actual))
        if actual.raw[:size.value] != path_bytes or path.is_symlink() or not path.is_file():
            raise FixtureError("private keychain path does not match the created handle")
        check("unlock private keychain", unlock(keychain, len(password), password, 1))
        identity = (keychain, len(service), service, len(account), account)
        check("add synthetic item", add(*identity, len(payload), payload, c.byref(created)))
        verify_owner(copy_keychain, release, created, keychain)

        # Get only the reference first; never extract data from an unverified item.
        check("find synthetic item", find(*identity, None, None, c.byref(found)))
        verify_owner(copy_keychain, release, found, keychain)
        check("read synthetic item", read(found, None, None, c.byref(size), c.byref(data)))
        if not data or size.value != len(payload) or c.string_at(data, size.value) != payload:
            raise FixtureError("synthetic item did not match")
        check("remove synthetic item", remove(found))
        if find(*identity, None, None, None) != ERR_SEC_ITEM_NOT_FOUND:
            raise FixtureError("synthetic item absence was not confirmed")
    finally:
        if data:
            free(None, data)
        for handle in (found, created, keychain):
            if handle:
                release(handle)
    return {"job": witness["job"], "source_commit": witness["source_commit"]}


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        with ExitStack() as resources:
            provenance = fixture(resources)
    except FixtureError as exc:
        sys.exit(str(exc))
    except Exception as exc:
        # Do not surface subprocess command vectors, arbitrary native output or paths.
        sys.exit(f"disposable fixture refused or failed: {type(exc).__name__}")

    print(json.dumps({
        "status": "blocked",
        "reauthorization": "blocked",
        "reauthorization_reason": "no trusted binding between a pending read and the system dialog",
        "fixture_lifecycle": "passed",
        "job": provenance["job"],
        "source_commit": provenance["source_commit"],
    }))


if __name__ == "__main__":
    main()
