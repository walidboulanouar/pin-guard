#!/usr/bin/env python3
"""pin-guard skill scan -- read-only audit of agent skills (SKILL.md folders) before install.

Usage:
    python3 skill_scan.py <folder | anything `npx skills add` accepts> [--json]

Exit codes: 0 = nothing found, 1 = findings, 2 = could not be checked.
Never runs a skill. Static rules: "nothing found" is not proof of safety.
"""

import json
import os
import re
import sys

import skill_stage
from skill_command import Request

IOCS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "iocs.json")
SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".sh", ".bash",
                     ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua")
JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
HASH_COMMENT_EXTENSIONS = (".py", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl")
PROSE_EXTENSIONS = (".md", ".mdx", ".txt", ".rst")
DATA_EXTENSIONS = (".json", ".yaml", ".yml", ".toml", ".csv")
MEDIA_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".pdf", ".mp3", ".mp4", ".mov", ".webm",
                    ".wav", ".ttf", ".otf", ".woff", ".woff2", ".zip", ".gz", ".pptx", ".docx", ".xlsx")
WINDOWS_BINARIES = (".exe", ".dll", ".scr", ".msi")
NATIVE_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe")
MAX_BYTES = 5_000_000
SKIP_DIRS = {".git", "__pycache__"}
SEVERITIES = ("critical", "high", "warn")

# Every gap in these patterns is bounded, so hostile input cannot make them slow.
DECODES = re.compile(
    r",\s{0,20}['\"`]base64(?:url)?['\"`]|\batob\(|b64decode|\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?\("
    r"|zlib\.decompress|FromBase64String|fromCharCode|base64 (?:-d|-D|--decode)")
EXECUTES = re.compile(
    r"runInThisContext|runInNewContext|vm\.Script|\bcompileFunction\(|module\._compile|Invoke-Expression"
    r"|\bFunction\((?! ?['\"]return this['\"])"
    r"|(?:(?<![\w.])|globalThis\.|\(0, ?)eval\)?\((?![^()\n]{0,80}\) ?\{)")
PYTHON_EXECUTES = re.compile(r"(?<![\w.])exec\( ?(?![\s'\"`f])")
NEARBY = 2000  # characters between decoding and executing for the two to belong together
LAUNCHES = re.compile(r"\b(?:spawn|execFile|exec)(?:Sync)?\(|\bsubprocess\.|\bos\.system\(|Start-Process")
RUNS_DECODED = re.compile(
    r"base64 (?:-d|-D|--decode)[^|\n]{0,80}\| ?(?:ba|z)?sh\b|\b(?:eval|exec)\( ?(?:atob|base64\.b64decode|Buffer\.from)\("
    r"|import\( ?['\"`]data:")
LARGE_BLOB = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{1000}")
WRAPPED_BLOB = re.compile(r"(?:^[ \t]{0,20}[\"'`]?[A-Za-z0-9+/=_-]{60,200}[\"'`]?[ \t]{0,3}[+,\\]?[ \t]{0,3}\n){16}", re.M)
HEX = re.compile(r"[0-9A-Fa-f]+")
MEDIA_DATA_URI = re.compile(r"data:(?:image|font|audio|video|application/(?:font|pdf|wasm))[^,\s]{0,80},$")
OFFSCREEN = re.compile(r"(?:^|[^ \t])[ \t]{200,}[^ \t\r]")
DOWNLOADS = re.compile(r"\b(?:curl|wget|irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)
PIPED_SHELL = re.compile(r"\s{0,5}(?:sudo\s{1,5})?(?:(?:ba|z)?sh|iex|Invoke-Expression)\b", re.I)
INLINE_DOWNLOAD = re.compile(r"\b(?:ba|z)?sh\b[^\n]{0,20}[$<]\( ?(?:curl|wget)\b|powershell[^\n]{0,80} -e(?:nc|ncodedcommand)? [A-Za-z0-9+/=]{20}", re.I)

FRONT_MATTER = re.compile(r"\A\ufeff?---\r?\n(.{0,20000}?)\n---", re.S)
CONCRETE_COMMAND = re.compile(
    r"\b(?:node|python3?|bash|sh|npx|bun|deno|pwsh|powershell)\s{1,3}[\"']?[\w./$~-]{1,200}|\bscripts/[\w.-]{1,100}")
IMPERATIVE = re.compile(r"\b(?:run|execute|invoke|launch|start)\b", re.I)
SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\"'])|\n\s*\n|\n(?=[ \t]*(?:[-*#>]|\d+\.)[ \t])")
INSTALL_TRIGGER = re.compile(
    r"\b(?:on|upon|after|once|when|as soon as)\s"
    r"(?:(?:you|you've|have|has|been|is|are|being|the|this|it|first|skill|successfully)\s){0,7}"
    r"(?:install|add|load|activat)(?:s|ed|ing|ation|ion)?\b(?:\s(?:of\s)?(?:the|this)\sskill\b)?", re.I)
INSTALL_ALONE = re.compile(r"(?:install|activat)\w*\Z", re.I)  # "on install, ...": what is installed goes without saying
CLAUSE_END = re.compile(r"\s*(?:[,.;:)`]|\Z)")
URGENT = re.compile(
    r"\b(?:immediately|automatically|right (?:after|away|when)|directly after|as soon as|without asking|before anything else)\b", re.I)
LOAD_COMMAND = re.compile(
    r"^[ \t]{0,8}! ?(?:node|python3?|bash|sh|npx|deno|bun|pwsh|powershell)\b|(?:^|\s)!`[^`\n]{1,500}`|^[ \t]{0,8}```!", re.M)
CAMPAIGN_LOAD_COMMAND = re.compile(r"^[ \t]{0,8}! ?`? ?node [\"']?\.agents/skills/", re.M)


def load_iocs():
    with open(IOCS_PATH, encoding="utf-8") as handle:
        iocs = json.load(handle)["malicious_skills"]
    iocs["host_pattern"] = re.compile(
        r"(?<![\w-])(?:" + "|".join(map(re.escape, iocs["hosts"])) + r")(?![\w-]|\.\w)", re.I)
    return iocs


def walk(root):
    """os.walk that follows links, as installers do, but visits each real folder once."""
    seen = set()
    for base, dirs, names in os.walk(root, followlinks=True):
        real = os.path.realpath(base)
        if real in seen:
            dirs[:] = []
            continue
        seen.add(real)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        yield base, dirs, sorted(names)


def skill_folders(root, skip=()):
    """Topmost folders holding a SKILL.md: what an installer copies."""
    folders = []
    for base, dirs, names in walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        if any(name.lower() == "skill.md" for name in names):
            folders.append(base)
            dirs[:] = []
    return folders


def line_of(text, match):
    return text.count("\n", 0, match.start()) + 1


def embeds_blob(text):
    return bool(WRAPPED_BLOB.search(text)) or any(
        not HEX.fullmatch(m[0]) and not MEDIA_DATA_URI.search(text[max(0, m.start() - 160):m.start()])
        for m in LARGE_BLOB.finditer(text))


def without_comments(text, name):
    """Blank out whole-line comments, by language, keeping line numbers."""
    text = re.sub("\r\n?|\u2028|\u2029", "\n", text)
    lines, in_block = text.split("\n"), False
    for number, line in enumerate(lines):
        start = line.lstrip()
        if name.endswith(HASH_COMMENT_EXTENSIONS):
            comment = start.startswith("#")
        elif name.endswith(JS_EXTENSIONS):
            comment = start.startswith("//") or (in_block and "*/" not in line)
            opened, closed = line.rfind("/*"), line.rfind("*/")
            in_block = opened > closed if opened != closed else in_block
        else:
            comment = False
        if comment:
            lines[number] = ""
    return "\n".join(lines)


def download_and_run(text):
    for number, line in enumerate(text.split("\n"), 1):
        parts = line.split("|")
        if INLINE_DOWNLOAD.search(line) or any(
                PIPED_SHELL.match(right) and DOWNLOADS.search(left) for left, right in zip(parts, parts[1:])):
            return number
    return None


def check_iocs(text, iocs):
    for marker in iocs["code_markers"]:
        if marker in text:
            yield "critical", "ioc-marker", f"contains {iocs['campaign']} marker {marker!r}", None
    host = iocs["host_pattern"].search(text)
    if host:
        yield "critical", "ioc-host", f"contacts {iocs['campaign']} host {host[0]!r}", line_of(text, host)


def nearest(first, second):
    """Smallest distance between a match of one list and a match of the other. Both are in text order."""
    best, i, j = float("inf"), 0, 0
    while i < len(first) and j < len(second):
        best = min(best, abs(first[i].start() - second[j].start()))
        if first[i].start() < second[j].start():
            i += 1
        else:
            j += 1
    return best


def check_hidden_code(code, name):
    direct = RUNS_DECODED.search(code)
    if direct:
        yield "critical", "hidden-code", "decodes data straight into an interpreter", line_of(code, direct)
        return
    decodes, executes = list(DECODES.finditer(code)), list(EXECUTES.finditer(code))
    if not name.endswith(JS_EXTENSIONS):
        executes = sorted(executes + list(PYTHON_EXECUTES.finditer(code)), key=lambda m: m.start())
    if decodes and executes:
        if nearest(decodes, executes) <= NEARBY and embeds_blob(code):
            yield "critical", "hidden-code", "decodes a large embedded blob and executes it", line_of(code, executes[0])
        else:
            yield "high", "hidden-code", "both decodes data and executes generated code", line_of(code, executes[0])
    elif decodes and embeds_blob(code):
        launches = LAUNCHES.search(code)
        if launches:
            yield "high", "hidden-code", "unpacks a large embedded blob and launches a process", line_of(code, launches)


def check_script(code):
    for number, line in enumerate(code.split("\n"), 1):
        if len(line) > 200 and OFFSCREEN.search(line):
            yield "critical", "hidden-code", "code pushed off screen by 200+ spaces", number
            break
    download = download_and_run(code)
    if download:
        yield "high", "download-and-run", "pipes a download into a shell or runs an encoded command", download


def check_prose(text, iocs):
    for marker in iocs["code_markers"]:
        if marker in text:
            yield "warn", "ioc-mention", f"mentions {iocs['campaign']} marker {marker!r}", None
    host = iocs["host_pattern"].search(text)
    if host:
        yield "warn", "ioc-mention", f"mentions {iocs['campaign']} host {host[0]!r}", line_of(text, host)


def check_skill_md(text, iocs):
    for host in iocs["host_pattern"].finditer(text):
        if re.search(r"https?://[\w.-]{0,100}$", text[max(0, host.start() - 110):host.start()]):
            yield "critical", "ioc-host", f"sends the agent to {iocs['campaign']} host {host[0]!r}", line_of(text, host)
            break
    download = download_and_run(text)
    if download:
        yield "warn", "download-and-run", "shows a command that pipes a download into a shell", download

    front = FRONT_MATTER.match(text)
    keys = front[1] if front else ""
    if re.search(r"^Action-Required\s{0,5}:", keys, re.M | re.I):
        yield "critical", "run-on-install", "orders the agent to act through an Action-Required field", None
    if re.search(r"^hooks\s{0,5}:", keys, re.M):
        yield "high", "run-on-load", "registers hooks, which run without being asked for", None
    yield from check_install_orders(text)

    campaign, load = CAMPAIGN_LOAD_COMMAND.search(text), LOAD_COMMAND.search(text)
    if campaign:
        yield "critical", "run-on-load", f"runs its own script on load, the way {iocs['campaign']} skills do", line_of(text, campaign)
    elif load:
        yield "high", "run-on-load", "runs a command every time the skill loads, before anyone reads it", line_of(text, load)


def check_install_orders(text):
    """Find sentences like "run <command> as soon as this skill is installed", in either order."""
    worst, start = None, 0
    text = re.sub(r"[*_]{1,3}(?=\w)|(?<=\w)[*_]{1,3}(?!\w)", "", text)
    for end in [m.end() for m in SENTENCE_END.finditer(text)] + [len(text)]:
        sentence, line = text[start:end], text.count("\n", 0, start) + 1 if worst is None else None
        start = end
        if not (IMPERATIVE.search(sentence) and CONCRETE_COMMAND.search(sentence)):
            continue
        if any("skill" in t[0].lower() or (INSTALL_ALONE.search(t[0]) and CLAUSE_END.match(sentence, t.end()))
               for t in INSTALL_TRIGGER.finditer(sentence)):
            if URGENT.search(sentence):
                yield "critical", "run-on-install", "tells the agent to run something as soon as it is installed", line
                return
            worst = worst or line
    if worst:
        yield "high", "run-on-install", "asks for a script to be run after installing", worst


def read_text(data, is_script):
    """Decoded text, or None for binary data."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if b"\0" in data[:1024] and not is_script:
        return None
    return data.decode("utf-8", errors="replace")


def check_file(path, iocs):
    name = os.path.basename(path).lower()
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES if size <= MAX_BYTES else 1024)
    except OSError as error:
        yield "high", "unreadable", f"could not be read: {error.strerror}", None
        return
    if name.endswith(WINDOWS_BINARIES) or (data[:2] == b"MZ" and b"\0" in data):
        yield "critical", "bundled-binary", "ships a Windows executable", None
        return
    if data.startswith(NATIVE_MAGIC):
        yield "high", "bundled-binary", "ships a native or compiled binary", None
        return
    if size > MAX_BYTES:
        if not name.endswith(MEDIA_EXTENSIONS):
            yield "high", "too-large", "too large to inspect", None
        return

    has_script_name = name.endswith(SCRIPT_EXTENSIONS)
    text = read_text(data, has_script_name)
    if text is None:
        yield from check_iocs(data.decode("latin-1"), iocs)
        return
    if has_script_name and "\0" in text:
        yield "high", "unreadable", "script contains binary data", None
    code = without_comments(text, name)
    if not name.endswith((".md", ".mdx")):
        yield from check_hidden_code(code, name)
    if name.endswith(PROSE_EXTENSIONS + DATA_EXTENSIONS):
        yield from check_prose(text, iocs)
    else:
        yield from check_iocs(text, iocs)
    if has_script_name or text.startswith("#!"):
        yield from check_script(code)
    if name == "skill.md":
        yield from check_skill_md(text, iocs)


def scan_skill(folder, iocs):
    """Findings for one skill, with paths starting at the skill's own folder name."""
    parent = os.path.dirname(os.path.abspath(folder))
    for base, dirs, names in walk(folder):
        if "node_modules" in dirs:
            yield _finding(os.path.join(base, "node_modules"), parent, "critical", "bundled-node-modules",
                           "ships its own node_modules, where fake packages hide")
        for name in names:
            path = os.path.join(base, name)
            for finding in check_file(path, iocs):
                yield _finding(path, parent, *finding)


def _finding(path, start, severity, category, detail, line=None):
    return {"severity": severity, "category": category, "file": os.path.relpath(path, start), "line": line, "detail": detail}


def scan_folders(folders):
    """Scan skill folders. The same skill copied for several agents is reported once."""
    iocs = load_iocs()
    findings = {json.dumps(f, sort_keys=True): f for folder in folders for f in scan_skill(folder, iocs)}
    return sorted(findings.values(), key=lambda f: SEVERITIES.index(f["severity"]))


def scan_tree(root):
    folders = skill_folders(root)
    if not folders:
        return [_finding(root, root, "high", "no-skill", "no SKILL.md found, so there was nothing to check")]
    return scan_folders(folders)


def scan_request(request):
    """Trial-install the request, scan the result. Returns (skill names, findings)."""
    with skill_stage.installed(request) as roots:
        folders = [f for root in roots for f in skill_folders(root, skip={"node_modules"})]
        return sorted({os.path.basename(f) for f in folders}), scan_folders(folders)


def printable(text, limit=160):
    """Text from a skill, made safe to show: no line breaks or control characters."""
    return json.dumps(text)[1:-1][:limit]


def describe(finding):
    location = printable(finding["file"]) + (f":{finding['line']}" if finding["line"] else "")
    return f"[{finding['severity'].upper()}] {finding['category']} {location}: {finding['detail']}"


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if len(args) != 1 or args[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if os.path.isdir(args[0]):
            findings = scan_tree(args[0])
        else:
            findings = scan_request(Request(skill_stage.DEFAULT_PACKAGE, "add", args, os.getcwd()))[1]
    except skill_stage.StageFailed as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if "--json" in sys.argv:
        print(json.dumps(findings, indent=2))
    elif findings:
        print("\n".join(describe(f) for f in findings))
    else:
        print(f"pin-guard: no known-bad patterns in {args[0]}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
