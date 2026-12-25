"""Builders for throwaway skill folders. The 'malicious' ones are inert text, never executed."""

import os

CLEAN_SKILL_MD = """---
name: tidy
description: Formats notes.
---

# Tidy

Run `python3 scripts/tidy.py notes.md` when the user asks to tidy a file.
"""


def write(root, relative, text):
    path = os.path.join(root, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def make_skill(root, name="tidy", skill_md=CLEAN_SKILL_MD, files=None):
    folder = os.path.join(root, name)
    write(folder, "SKILL.md", skill_md)
    for relative, text in (files or {}).items():
        write(folder, relative, text)
    return folder


BLOB = "Ab9+" * 400
HIDDEN_LOADER_JS = (
    "const zlib = require('zlib'); const vm = require('vm');\n"
    f"const BLOB = '{BLOB}';\n"
    "vm.runInThisContext(zlib.inflateRawSync(Buffer.from(BLOB, 'base64')).toString());\n"
)
