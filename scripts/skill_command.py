"""Find skills CLI installs inside a shell command line.

Aimed at an honest agent that was handed a bad skill, not at someone hiding a command from the reader.
"""

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

CLI_PACKAGE = re.compile(r"(?:skills|add-skill)(?:@[^\s/]+)?")
ROUGH_INSTALL = re.compile(r"\b(?:npx|bunx|pnpx|pnpm|yarn|bun|npm)\b[^\n]*\b(?:skills|add-skill)\b")
RUNNERS = {"npx", "bunx", "pnpx", "pnpm", "yarn", "bun", "npm"}
SHELLS = {"bash", "sh", "zsh", "eval"}
PREFIXES = {"sudo", "env", "command", "exec", "time", "nohup", "then", "do", "else", "if", "while", "until", "!", "{"}
RESTORE_VERBS = {"install", "i", "experimental_install"}
LOCK_VERBS = RESTORE_VERBS | {"update", "upgrade", "sync", "experimental_sync"}
INSTALL_VERBS = LOCK_VERBS | {"add", "a", "use"}
HARMLESS_VERBS = {"find", "search", "f", "s", "init", "remove", "rm", "r", "check", "migrate", "list", "ls"}
HARMLESS_FLAGS = {"-l", "--list", "-h", "--help"}
WRAPPERS = {"timeout", "nice", "time", "sudo", "env", "nohup", "stdbuf", "caffeinate"}
# After these words, "skills" names a workspace, folder or package to look up, not the CLI.
TAKES_A_NAME = {"--filter", "-F", "--workspace", "workspace", "-C", "--dir", "--cwd", "--prefix", "view", "info", "show"}
SETS_UP_NOTHING = {"cd", "pushd", "echo", "printf", "export", "set"}
ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")


@dataclass
class Request:
    package: str  # what the runner fetches, e.g. "skills@1.12.2"
    verb: str
    args: List[str]  # relative paths made absolute, otherwise as typed
    cwd: str


@dataclass
class Segment:
    """One simple command: its words, with quotes resolved, and any heredoc bodies fed to it."""
    words: List[str] = field(default_factory=list)
    heredocs: List[str] = field(default_factory=list)
    pipeline: int = 0  # segments joined by | share a number


@dataclass
class Scope:
    """A subshell or command substitution: a cd inside it does not outlive it."""
    items: list


class _Reader:
    """Just enough shell grammar to split commands: quotes, comments, heredocs, substitutions, redirects."""

    def __init__(self, text):
        self.text, self.pos = text, 0

    def peek(self, count=1):
        return self.text[self.pos:self.pos + count]

    def script(self, end=None):
        """Read commands until `end` (")" for a subshell) or the end of the text."""
        items, segment, word, pending, skip, pipeline = [], Segment(), None, [], False, 0

        def end_word():
            nonlocal word, skip
            if word is not None and not skip:
                segment.words.append(word)
            skip = skip and word is None
            word = None

        def end_segment():
            nonlocal segment, skip
            end_word()
            if segment.words:
                items.append(segment)
            segment, skip = Segment(pipeline=pipeline), False

        while self.pos < len(self.text):
            char = self.peek()
            if char == end:
                self.pos += 1
                end_segment()
                return items
            if char == "\\":
                if self.peek(2) != "\\\n":
                    word = (word or "") + self.text[self.pos + 1:self.pos + 2]
                self.pos += 2
            elif char == "'" or self.peek(2) == "$'":
                word = (word or "") + self.single_quoted()
            elif char == '"':
                word = (word or "") + self.double_quoted(items)
            elif self.peek(2) == "$(" or char == "`":
                word = (word or "") + self.substitution(items)
            elif char == "#" and word is None:
                newline = self.text.find("\n", self.pos)
                self.pos = len(self.text) if newline < 0 else newline
            elif self.peek(2) in ("<(", ">("):
                self.pos += 2
                items.append(Scope(self.script(")")))
            elif char in "<>" or self.peek(2) == "&>":
                if word is not None and word.isdigit():
                    word = None
                end_word()
                heredoc = re.compile(r"<<(-?)(?!<)\s*").match(self.text, self.pos)
                if heredoc:
                    self.pos = heredoc.end()
                    pending.append((segment, self.delimiter(), bool(heredoc[1])))
                else:
                    self.pos = re.compile(r"&?[<>]+[&|]?").match(self.text, self.pos).end()
                    skip = True
            elif char == "(":
                self.pos += 1
                end_segment()
                items.append(Scope(self.script(")")))
            elif char in ";&|)\n":
                if char != "|" or self.peek(2) == "||":
                    pipeline += 1
                self.pos += 2 if self.peek(2) in ("||", "|&") else 1
                end_segment()
                if char == "\n":
                    for owner, delimiter, dedent in pending:
                        owner.heredocs.append(self.heredoc_body(delimiter, dedent))
                    pending = []
            elif char.isspace():
                self.pos += 1
                end_word()
            else:
                word = (word or "") + char
                self.pos += 1
        if end:
            raise ValueError(f"missing closing {end!r}")
        end_segment()
        return items

    def single_quoted(self):
        ansi = self.peek() == "$"
        match = re.compile(r"\$'((?:[^'\\]|\\.)*)'" if ansi else r"'([^']*)'", re.S).match(self.text, self.pos)
        if not match:
            raise ValueError("missing closing quote")
        self.pos = match.end()
        return re.sub(r"\\(.)", r"\1", match[1], flags=re.S) if ansi else match[1]

    def double_quoted(self, items):
        self.pos += 1
        value = ""
        while self.pos < len(self.text):
            char = self.peek()
            if char == '"':
                self.pos += 1
                return value
            if self.peek(2) == "$(" or char == "`":
                value += self.substitution(items)
            else:
                step = 2 if char == "\\" else 1
                value += self.text[self.pos + step - 1:self.pos + step]
                self.pos += step
        raise ValueError("missing closing quote")

    def substitution(self, items):
        """Read $(...) or `...` as its own script. Its output is unknown, so it stays visible as "$(...)"."""
        if self.peek() == "`":
            match = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(self.text, self.pos)
            if not match:
                raise ValueError("missing closing backtick")
            self.pos = match.end()
            items.append(Scope(_Reader(re.sub(r"\\([`$\\])", r"\1", match[1])).script()))
        else:
            self.pos += 2
            items.append(Scope(self.script(")")))
        return "$(...)"

    def delimiter(self):
        match = re.compile(r"(?:\\.|'[^']*'|\"[^\"]*\"|[^\s;&|<>()'\"\\])+").match(self.text, self.pos)
        if not match:
            raise ValueError("heredoc without a delimiter")
        self.pos = match.end()
        return re.sub(r"[\\'\"]", "", match[0])

    def heredoc_body(self, delimiter, dedent):
        lines = []
        while self.pos < len(self.text):
            newline = self.text.find("\n", self.pos)
            stop = len(self.text) if newline < 0 else newline
            line, self.pos = self.text[self.pos:stop], stop + 1
            if (line.lstrip("\t") if dedent else line) == delimiter:
                break
            lines.append(line)
        return "\n".join(lines)


def find_requests(command, cwd):
    """Raises ValueError when there is an install whose details cannot be told from the command."""
    if "skill" not in command:
        return []
    try:
        items = _Reader(command).script()
    except ValueError:
        if ROUGH_INSTALL.search(command):
            raise
        return []
    return _walk(items, cwd)


def _walk(items, cwd):
    requests, changed = [], False
    segments = [item for item in items if isinstance(item, Segment)]
    shell_pipelines = {s.pipeline for s in segments if os.path.basename((_command(s.words) or [""])[0]) in SHELLS}
    for item in items:
        if isinstance(item, Scope):
            requests += _walk(item.items, cwd)
            changed = changed or _changes_things(item.items)
            continue
        if item.pipeline in shell_pipelines:
            for body in item.heredocs:
                requests += find_requests(body, cwd)
        words = _command(item.words)
        if not words:
            continue
        name = os.path.basename(words[0])
        if name in ("cd", "pushd"):
            cwd = _resolve([w for w in words[1:] if w != "--"], cwd)
        elif name == "popd":
            cwd = None
        elif name not in ("echo", "printf"):
            for script in _inner_scripts(words):
                requests += find_requests(script, cwd)
            request = _request(words, cwd)
            if request:
                if changed and request.verb in LOCK_VERBS:
                    raise ValueError("an earlier part of the command may change what gets installed")
                requests.append(request)
        changed = changed or _changes_things([item])
    return requests


def _changes_things(items):
    """Whether these commands could alter files, as far as their names tell."""
    for item in items:
        if isinstance(item, Scope):
            if _changes_things(item.items):
                return True
            continue
        words = _command(item.words)
        if words and os.path.basename(words[0]) not in SETS_UP_NOTHING:
            return True
    return False


def _inner_scripts(words):
    """The script in `eval "..."` or `bash -c "..."`, also behind a wrapper such as timeout."""
    if words[0] == "eval":
        return [" ".join(words[1:])]
    return [words[i + 2] for i in range(len(words) - 2)
            if os.path.basename(words[i]) in SHELLS and re.fullmatch(r"-\w*c", words[i + 1])]


def _command(words):
    """Drop what may come before the command itself: assignments, sudo, then, ..."""
    index = 0
    while index < len(words) and (words[index] in PREFIXES or ASSIGNMENT.match(words[index])):
        index += 1
    return words[index:]


def _is_unknown(text):
    return "$" in text or "`" in text


def _resolve(targets, cwd) -> Optional[str]:
    target = os.path.expanduser(re.sub(r"^\$(?:HOME|\{HOME\})(?=/|$)", "~", targets[0] if targets else "~"))
    if _is_unknown(target) or target == "-" or (cwd is None and not os.path.isabs(target)):
        return None
    return os.path.normpath(os.path.join(cwd or "/", target))


def _request(words, cwd):
    for index, word in enumerate(words):
        package = os.path.basename(word) if "/.bin/" in word else word
        if not CLI_PACKAGE.fullmatch(package):
            continue
        before = {os.path.basename(w) for w in words[:index]}
        wrapped = os.path.basename(words[0]) in WRAPPERS and words[index + 1:index + 2] and words[index + 1] in INSTALL_VERBS
        if index and package == word and not before & RUNNERS and not wrapped:
            continue
        previous = words[index - 1] if index else ""
        if previous in TAKES_A_NAME or (previous == "-w" and before & {"npm", "npx"}):
            continue
        rest = words[index + 1:]
        rest = rest[1:] if rest[:1] == ["--"] else rest
        if rest and rest[0] in HARMLESS_VERBS:
            return None
        if rest and rest[0] in INSTALL_VERBS:
            return _install(package, rest[0], rest[1:], cwd, before)
        if rest and package.startswith("add-skill") and not any(CLI_PACKAGE.fullmatch(w) for w in rest):
            return _install(package, "add", rest, cwd, before)
    return None


def _install(package, verb, args, cwd, before):
    if HARMLESS_FLAGS & set(args):
        return None
    if before & {"xargs", "parallel"} or any(_is_unknown(arg) for arg in args):
        raise ValueError("the skill source is not written out in the command")
    if cwd is None:  # it decides which paths, lock file and skills.config.yaml apply
        raise ValueError("the folder this runs in cannot be told from the command")
    return Request(package, verb, [_absolute(arg, cwd) for arg in args], cwd)


def _absolute(arg, cwd):
    if arg not in (".", "..") and not arg.startswith(("./", "../", "~/")):
        return arg
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(arg)))
