#!/usr/bin/env python3
"""Claude Code PreToolUse hook: scan agent skills before `npx skills` installs them.

critical finding, or an install that cannot be checked -> deny
high finding                                           -> ask the person
otherwise                                              -> normal permission flow, with a note
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
from dataclasses import asdict

import skill_command
import skill_scan
import skill_stage

# Must stay under the hook's own timeout in settings.json: a hook that times out lets the command through.
TIMEOUT_SECONDS = float(os.environ.get("PIN_GUARD_SKILL_TIMEOUT", 240))
MAX_LISTED = 8


class CheckFailed(RuntimeError):
    pass


def check(requests):
    """Run the scans in a child process, which can be killed on time whatever it is stuck in."""
    with tempfile.TemporaryDirectory(prefix="pin-guard-") as tmp:  # also clears up after a killed child
        child = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--worker"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
                                 env={**os.environ, "TMPDIR": tmp})
        try:
            output, errors = child.communicate(json.dumps([asdict(r) for r in requests]), timeout=TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.communicate()
            raise CheckFailed(f"it ran out of time after {TIMEOUT_SECONDS:g} seconds") from None
    if child.returncode:
        raise CheckFailed((errors.strip().splitlines() or ["the scan crashed"])[-1])
    return json.loads(output)


def worker():
    results = []
    for fields in json.load(sys.stdin):
        try:
            names, findings = skill_scan.scan_request(skill_command.Request(**fields))
        except skill_stage.StageFailed as error:
            sys.exit(str(error))
        results.append({"names": names, "findings": findings})
    print(json.dumps(results))


def respond(decision=None, reason=None, note=None):
    output = {"hookEventName": "PreToolUse"}
    if decision:
        output.update(permissionDecision=decision, permissionDecisionReason=reason)
    if note:
        output["additionalContext"] = note
    print(json.dumps({"hookSpecificOutput": output}))


def report(results, severity):
    lines = [skill_scan.describe(f) for result in results for f in result["findings"] if f["severity"] == severity]
    extra = len(lines) - MAX_LISTED
    return "\n".join(lines[:MAX_LISTED] + ([f"...and {extra} more"] if extra > 0 else []))


def decide(results):
    critical, high, warn = (report(results, severity) for severity in skill_scan.SEVERITIES)
    if critical:
        respond("deny", "pin-guard blocked this skill install. Do not install it another way; "
                        f"show the user these findings:\n{critical}")
    elif high:
        respond("ask", f"pin-guard wants a person to look at this before it is installed:\n{high}")
    else:
        names = sorted({name for result in results for name in result["names"]})
        if not names:
            respond(note="pin-guard: this command installs no skills, so nothing was scanned.")
        else:
            listed = ", ".join(skill_scan.printable(name, 60) for name in names[:20])
            respond(note=f"pin-guard scanned {len(names)} skill(s) ({listed}) and found no known-bad patterns to stop "
                         "for. Static check only; read SKILL.md before using it." + (f"\nWorth a look:\n{warn}" if warn else ""))


def main():
    event = json.load(sys.stdin)
    command = event.get("tool_input", {}).get("command", "")
    try:
        requests = skill_command.find_requests(command, event.get("cwd") or os.getcwd())
        if requests:
            decide(check(requests))
    except Exception as error:  # an install that cannot be checked must not go through
        respond("deny", f"pin-guard could not check this skill install: {error}. Nothing was installed. Run the install "
                        "as its own command with the source written out. If it is still refused, tell the user, who can "
                        "inspect the skill and install it from their own terminal.")


if __name__ == "__main__":
    worker() if "--worker" in sys.argv else main()
