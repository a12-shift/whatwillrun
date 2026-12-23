import io
import struct
import tarfile
import time
import zipfile

import pytest

from whatwillrun.sniff import file_kind, list_archive, read_member, script_language


def a_zip(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, body in files.items():
            archive.writestr(name, body)
    return out.getvalue()


def a_tar(files, mode="w:gz"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as archive:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + b"\0" * 20, "windows_program"),
        (b"\x7fELF\x02\x01", "linux_program"),
        (b"\xcf\xfa\xed\xfe\x07\0\0\x01", "mac_program"),
        (b"\xca\xfe\xba\xbe\0\0\0\x02", "mac_program"),
        (b"\xca\xfe\xba\xbe\0\0\0\x34", "java_class"),
        (a_zip({"a.txt": b"x"}), "zip"),
        (a_zip({"AndroidManifest.xml": b"x", "classes.dex": b"x"}), "android_app"),
        (a_zip({"META-INF/MANIFEST.MF": b"x", "A.class": b"x"}), "java_program"),
        (a_tar({"a": b"x"}), "tar"),
        (b"7z\xbc\xaf\x27\x1c\0\4", "7z"),
        (b"Rar!\x1a\x07\x01\0", "rar"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "msi"),
        (b"%PDF-1.7", "pdf"),
        (b"\x89PNG\r\n\x1a\n", "image"),
        (b"<!DOCTYPE html><html>", "html"),
        (b"\n  <html lang='en'>", "html"),
        (b"echo hello", "text"),
        (b"\0\1\2\3" * 10, "unknown"),
        (b"", "empty"),
    ],
)
def test_the_real_kind_of_a_file(data, kind):
    assert file_kind(data) == kind


def test_a_page_full_of_comments_does_not_hold_the_check():
    began = time.monotonic()
    assert file_kind(b"<!--" + b"--><!--" * 400) == "text"
    assert file_kind(b"<!-- a --> <!-- <b> -- -->\n<html>") == "html"
    assert time.monotonic() - began < 2


@pytest.mark.parametrize(
    ("text", "hint", "language"),
    [
        ("#!/bin/sh\necho", "", "shell"),
        ("#!/usr/bin/env bash\n", "x.ps1", "shell"),
        ("#!/usr/bin/env python3\n", "", "python"),
        ("$ErrorActionPreference = 'Stop'\nWrite-Host hi", "", "powershell"),
        ("param([string]$x)\nInvoke-WebRequest $x", "", "powershell"),
        ("@echo off\r\nset a=1", "", "batch"),
        ("echo hi", "https://a.example/install.ps1?x=1", "powershell"),
        ("echo hi", "install.cmd", "batch"),
        ('if [ -z "$x" ]; then\n echo\nfi', "", "shell"),
        ("import os\nprint(1)", "a.py", "python"),
        ("hello world", "", ""),
    ],
)
def test_the_language_of_a_script(text, hint, language):
    assert script_language(text, hint) == language


@pytest.mark.parametrize("make", [a_zip, a_tar])
def test_what_an_archive_holds(make):
    data = make({"dir/run.exe": b"MZ123", "read.txt": b"hi"})
    found = list_archive(data)
    assert [(m.name, m.size, m.encrypted) for m in found] == [
        ("dir/run.exe", 5, False),
        ("read.txt", 2, False),
    ]
    assert read_member(data, "dir/run.exe") == b"MZ123"
    assert read_member(data, "DIR\\RUN.EXE") == b"MZ123"
    assert read_member(data, "none") is None


def test_an_archive_with_a_password():
    data = bytearray(a_zip({"1.exe": b"MZ"}))
    data[6] |= 1  # the "encrypted" mark, in both headers of the file
    data[data.index(b"PK\x01\x02") + 8] |= 1
    assert list_archive(bytes(data))[0].encrypted
    assert read_member(bytes(data), "1.exe") is None


def test_a_broken_archive_is_not_an_error():
    assert list_archive(b"PK\x03\x04garbage") == []
    assert list_archive(b"\x1f\x8bgarbage") == []


def test_a_member_that_is_too_big_is_not_read():
    data = a_zip({"big": b"0" * 1000})
    assert read_member(data, "big", limit=100) is None


@pytest.mark.parametrize("make", [a_zip, a_tar])
def test_a_member_is_found_when_the_script_drops_its_folder(make):
    """`tar --strip-components=1`, as the installer of pnpm does."""
    data = make({"package/readme.txt": b"hi", "package/pnpm.exe": b"MZ"})
    assert read_member(data, "pnpm.exe") == b"MZ"
    two = make({"a/pnpm.exe": b"MZ1", "b/pnpm.exe": b"MZ2"})
    assert read_member(two, "pnpm.exe") is None  # which one would run is not known
    assert read_member(make({"a/pnpm.exe": b"MZ1", "pnpm.exe": b"MZ2"}), "pnpm.exe") == b"MZ2"


@pytest.mark.parametrize("make", [a_zip, a_tar])
def test_a_member_is_found_when_the_script_writes_a_star(make):
    """`"$folder"/*/install`, as the installer of Nix does."""
    data = make({"nix-2/lib/install": b"no", "nix-2/install": b"#!/bin/sh"})
    assert read_member(data, "*/install") == b"#!/bin/sh"
    assert read_member(make({"a/install": b"1", "b/install": b"2"}), "*/install") is None
