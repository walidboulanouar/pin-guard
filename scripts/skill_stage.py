"""Trial-install skills with the real skills CLI into a throwaway home, so pin-guard scans what would land.

Predicting what the CLI installs (refs, symlinks, submodules, lock files, aliases) means reimplementing it,
and every difference is a way past the scan. The CLI only copies files; it does not run skills.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager

from skill_command import LOCK_VERBS, RESTORE_VERBS

SYNC_VERBS = {"sync", "experimental_sync"}
DEFAULT_PACKAGE = "skills@1.12.2"
# An allowlist: the CLI and git obey many variables (CLAUDE_CONFIG_DIR, GIT_DIR, ...) that point at real folders.
KEEP_ENV = {"PATH", "LANG", "USER", "LOGNAME", "SSH_AUTH_SOCK", "SYSTEMROOT", "GH_HOST", "GH_TOKEN", "GITHUB_TOKEN",
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR"}


class StageFailed(RuntimeError):
    """The trial install did not finish, so there is nothing trustworthy to scan."""


@contextmanager
def installed(request):
    """Yield the folders the request installed skills into."""
    with tempfile.TemporaryDirectory(prefix="pin-guard-") as root:
        root = os.path.realpath(root)
        home, tmp, cli = (os.path.join(root, name) for name in ("home", "tmp", "cli"))
        # Same depth as the real folder, so a parent's node_modules can sit where the CLI looks for it.
        project = os.path.join(root, "project", request.cwd.lstrip(os.sep))
        for folder in (home, tmp, cli, project):
            os.makedirs(folder)
        _copy_config(request.cwd, home, project)
        if request.verb in LOCK_VERBS:
            _copy_state(request, home, project)
        _refuse_outside_links(root, project)
        if request.verb in SYNC_VERBS:
            _link_packages(request.cwd, project)
        _run_cli(request, cli, project, _environment(home, tmp))
        yield [home, project] + ([tmp] if request.verb == "use" else [])


def _run_cli(request, cli, project, env):
    # Not npx: it corrupts its shared cache when two runs unpack the same package at once.
    _run(["npm", "install", "--prefix", cli, "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error",
          request.package], cli, env, f"npm could not fetch {request.package}")
    args = _without_agents(request.args) if request.verb == "use" else request.args
    yes = [] if request.verb == "use" or _is_restore(request) else ["-y"]
    binary = os.path.join(cli, "node_modules", ".bin", request.package.split("@")[0])
    _run([binary, request.verb, *yes, *args], project, env, "the skills CLI failed")


def _run(command, cwd, env, failure):
    try:
        done = subprocess.run(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    except OSError as error:
        raise StageFailed(f"{failure}: {error.strerror}") from None
    if done.returncode:
        plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", done.stdout + done.stderr)
        lines = [line.strip(" │■└◆◇▲●") for line in re.split(r"[\r\n◒◐◓◑]", plain) if "…" not in line and "..." not in line]
        raise StageFailed(f"{failure}: " + " / ".join([line for line in lines if line][-4:])[:400])


def _environment(home, tmp):
    env = {name: value for name, value in os.environ.items()
           if name.upper() in KEEP_ENV or name.startswith("LC_") or name.lower().startswith("npm_config_")}
    env.update(HOME=home, USERPROFILE=home, TMPDIR=tmp, TEMP=tmp, TMP=tmp,
               DISABLE_TELEMETRY="1", NO_COLOR="1", GIT_TERMINAL_PROMPT="0")
    env.setdefault("npm_config_cache", os.path.expanduser("~/.npm"))
    for name, path in (("npm_config_userconfig", "~/.npmrc"), ("GIT_CONFIG_GLOBAL", "~/.gitconfig")):
        if os.path.isfile(os.path.expanduser(path)):
            env.setdefault(name, os.path.expanduser(path))
    return env


def _without_agents(args):
    """`skills use --agent x` starts that agent; the trial only needs the files."""
    kept, dropping = [], False
    for arg in args:
        if arg.startswith("-"):
            dropping = arg in ("-a", "--agent")
            if dropping or arg.startswith("--agent="):
                continue
        elif dropping:
            continue
        kept.append(arg)
    return kept


def _is_restore(request):
    return request.verb in RESTORE_VERBS and all(arg.startswith("-") for arg in request.args)


def _copy_files(names, source, target):
    for name in names:
        if os.path.isfile(os.path.join(source, name)):
            os.makedirs(target, exist_ok=True)
            shutil.copy(os.path.join(source, name), target)


def _copy_config(cwd, home, project):
    """Settings such as fullDepth change which skills are installed."""
    _copy_files(("skills.config.yaml", "skills.config.yml"), cwd, project)
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    _copy_files(("config.yaml", "config.yml"), os.path.join(config, "skills"), os.path.join(home, ".config", "skills"))


def _copy_state(request, home, project):
    """Give update, restore and sync the state they read. With no skills present, they install every one."""
    if not os.path.isdir(request.cwd):
        raise StageFailed(f"{request.cwd} is not a folder")
    if _is_restore(request) and not os.path.isfile(os.path.join(request.cwd, "skills-lock.json")):
        raise StageFailed(f"there is no skills-lock.json in {request.cwd} to restore from")
    if request.verb in SYNC_VERBS and {"-r", "--recursive"} & set(request.args):
        raise StageFailed("a recursive sync cannot be checked; run it in one package at a time")
    state = os.environ.get("XDG_STATE_HOME")
    global_lock = os.path.join(state, "skills") if state else os.path.expanduser("~/.agents")
    _copy_files((".skill-lock.json",), global_lock, os.path.join(home, ".agents"))
    _copy_files(("skills-lock.json", "package.json"), request.cwd, project)
    _copy_local_sources(request.cwd, project)


def _copy_local_sources(cwd, project):
    """Skills a project vendors next to its lock file are installed from a path relative to it."""
    try:
        with open(os.path.join(project, "skills-lock.json"), encoding="utf-8") as handle:
            entries = json.load(handle)["skills"].values()
    except (OSError, ValueError, KeyError):
        return  # no lock, or one the CLI itself will reject
    for entry in entries:
        source = entry.get("source", "") if entry.get("sourceType") == "local" else ""
        path = os.path.normpath(source)
        if source and not os.path.isabs(path) and not path.startswith("..") and os.path.isdir(os.path.join(cwd, path)):
            shutil.copytree(os.path.join(cwd, path), os.path.join(project, path), symlinks=True, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns(".git", "node_modules") if path == "." else None)


def _refuse_outside_links(root, project):
    """The CLI writes into the trial project, so no link there may lead to a real folder."""
    for base, dirs, names in os.walk(project):
        for name in dirs + names:
            path = os.path.join(base, name)
            if os.path.islink(path) and not (os.path.exists(path) and os.path.realpath(path).startswith(root + os.sep)):
                raise StageFailed(f"{os.path.relpath(path, project)!r} is a link that leads outside the project")


def _link_packages(cwd, project):
    """sync installs skills from node_modules here and in every parent folder. It only reads them."""
    while True:
        if os.path.isdir(os.path.join(cwd, "node_modules")):
            os.symlink(os.path.join(cwd, "node_modules"), os.path.join(project, "node_modules"))
        if cwd == os.path.dirname(cwd):
            return
        cwd, project = os.path.dirname(cwd), os.path.dirname(project)
