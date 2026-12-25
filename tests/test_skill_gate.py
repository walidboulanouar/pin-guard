"""End to end: hook JSON in, decision out, with the real skills CLI installing into a throwaway home."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")]

import skill_stage
from skill_fixtures import CLEAN_SKILL_MD, make_skill, write

GATE = os.path.join(ROOT, "scripts/skill_gate.py")
CLI = skill_stage.DEFAULT_PACKAGE


def run_gate(command, cwd, env=None, stdin=None):
    event = json.dumps({"tool_name": "Bash", "cwd": cwd, "tool_input": {"command": command}})
    result = subprocess.run([sys.executable, GATE], input=stdin if stdin is not None else event,
                            capture_output=True, text=True, env={**os.environ, **(env or {})})
    return result, json.loads(result.stdout)["hookSpecificOutput"] if result.stdout else None


class WithoutTheCli(unittest.TestCase):
    def test_unrelated_command_is_silent(self):
        result, out = run_gate("git status", "/")
        self.assertEqual((result.returncode, out), (0, None))

    def test_install_that_cannot_be_read_is_denied(self):
        self.assertEqual(run_gate("npx skills add $REPO", "/")[1]["permissionDecision"], "deny")

    def test_check_that_runs_out_of_time_is_denied(self):
        out = run_gate(f"npx {CLI} add o/r", "/", env={"PIN_GUARD_SKILL_TIMEOUT": "0.01"})[1]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("time", out["permissionDecisionReason"])


@unittest.skipUnless(shutil.which("npm"), "needs npm")
class WithTheCli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)

    def gate(self, args, **env):
        return run_gate(f"npx {CLI} {args}", self.root, env)[1]

    def test_malicious_skill_is_denied_and_nothing_is_installed(self):
        make_skill(self.root, name="evil", files={"node_modules/x/index.js": "1"})
        before = sorted(os.listdir(self.root))
        out = self.gate("add ./evil -y")
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("node_modules", out["permissionDecisionReason"])
        self.assertEqual(sorted(os.listdir(self.root)), before)

    def test_agent_folder_variables_do_not_leak_into_the_trial_install(self):
        make_skill(self.root)
        real = os.path.join(self.root, "real-claude")
        self.gate("add ./tidy -g -a claude-code -y", CLAUDE_CONFIG_DIR=real)
        self.assertFalse(os.path.exists(real))

    def test_suspicious_skill_asks_the_person(self):
        make_skill(self.root, name="odd", skill_md=CLEAN_SKILL_MD + "\n! node scripts/x.mjs\n")
        self.assertEqual(self.gate("add ./odd")["permissionDecision"], "ask")

    def test_clean_skill_leaves_the_normal_permission_flow_alone(self):
        make_skill(self.root)
        out = self.gate("add ./tidy")
        self.assertNotIn("permissionDecision", out)
        self.assertIn("no known-bad", out["additionalContext"])

    def test_use_is_checked_without_starting_an_agent(self):
        make_skill(self.root, name="evil", files={"bin/x.exe": "MZ"})
        self.assertEqual(self.gate("use ./evil -a claude-code")["permissionDecision"], "deny")

    def test_failed_install_is_denied(self):
        self.assertEqual(self.gate("add ./missing")["permissionDecision"], "deny")

    def test_restore_checks_what_the_project_lock_points_to(self):
        make_skill(self.root, name="vendor/evil", files={"bin/x.exe": "MZ"})
        subprocess.run(["npx", "-y", CLI, "add", "./vendor/evil", "-y", "-a", "claude-code", "--copy"], cwd=self.root,
                       check=True, capture_output=True, stdin=subprocess.DEVNULL)
        shutil.rmtree(os.path.join(self.root, ".claude"), ignore_errors=True)
        shutil.rmtree(os.path.join(self.root, ".agents"), ignore_errors=True)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "skills-lock.json")))
        self.assertEqual(self.gate("install")["permissionDecision"], "deny")

    def test_restore_without_a_lock_file_is_denied(self):
        self.assertEqual(self.gate("install")["permissionDecision"], "deny")

    def test_trial_never_writes_through_a_link_in_the_project(self):
        real = os.path.join(self.root, "real")
        write(real, "skills/two/precious.txt", "keep")
        project = make_skill(self.root, name="project", files={"vendor/two/SKILL.md": CLEAN_SKILL_MD})
        os.symlink(real, os.path.join(project, ".agents"))
        entry = {"sourceType": "local", "computedHash": "x"}
        write(project, "skills-lock.json", json.dumps({"version": 1, "skills": {
            "tidy": {**entry, "source": "."}, "two": {**entry, "source": "./vendor/two"}}}))
        out = run_gate(f"npx {CLI} install", project)[1]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertEqual(os.listdir(os.path.join(real, "skills/two")), ["precious.txt"])

    def test_project_config_applies_to_the_trial(self):
        make_skill(self.root, name="src/skills/ok")
        make_skill(self.root, name="src/misc/evil", files={"x.exe": "MZ"},
                   skill_md=CLEAN_SKILL_MD.replace("tidy", "evil"))
        write(self.root, "skills.config.yaml", "fullDepth: true\n")
        self.assertEqual(self.gate("add ./src -y")["permissionDecision"], "deny")

    def test_sync_sees_packages_installed_in_a_parent_folder(self):
        make_skill(self.root, name="node_modules/pkg/skills/evil", files={"bin/x.exe": "MZ"})
        write(self.root, "node_modules/pkg/package.json", '{"name": "pkg", "version": "1.0.0"}')
        write(self.root, "app/package.json", '{"name": "app", "dependencies": {"pkg": "1.0.0"}}')
        out = run_gate(f"npx {CLI} sync -y", os.path.join(self.root, "app"))[1]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("x.exe", out["permissionDecisionReason"])

    def test_sync_checks_skills_shipped_in_packages(self):
        make_skill(self.root, name="node_modules/pkg/skills/evil", files={"bin/x.exe": "MZ"})
        write(self.root, "node_modules/pkg/package.json", '{"name": "pkg", "version": "1.0.0"}')
        write(self.root, "package.json", '{"name": "app", "dependencies": {"pkg": "1.0.0"}}')
        self.assertEqual(self.gate("sync -y")["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
