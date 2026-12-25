import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import skill_command


def found(command):
    return [(r.verb, r.args) for r in skill_command.find_requests(command, "/work")]


class Installs(unittest.TestCase):
    def test_every_way_to_start_an_install(self):
        for command in (
            "npx skills add o/r",
            "npx -y skills@1.12.2 add o/r",
            "npx --registry https://r.example skills add o/r",
            "npx -p skills skills add o/r",
            "npx --yes --package skills@latest -- skills add o/r",
            "npm exec skills -- add o/r",
            "npm exec -- skills add o/r",
            "npx add-skill o/r",
            "npx add-skill@1.0.0 o/r",
            "bunx skills add o/r",
            "pnpm dlx skills add o/r",
            "pnpm --filter web exec skills add o/r",
            "yarn skills add o/r",
            "./node_modules/.bin/skills add o/r",
            "skills add o/r",
            "FOO=1 sudo npx skills add o/r",
            "timeout 60 npx skills add o/r",
            "timeout 60 skills add o/r",
            "timeout 60 bash -c 'npx skills add o/r'",
            "sudo -E bash -lc 'npx skills add o/r'",
            "pnpm -w skills add o/r",
            "if true; then npx skills add o/r; fi",
            "cd app && npx skills add o/r 2>&1 | tail -5",
            "npx skills add o/r &> log.txt",
            "ls\nnpx skills add \\\n  o/r\necho done",
            "npx skills add o/r # install it",
            "# Don't prompt\nnpx skills add o/r\n# We're done",
            'bash -c "npx skills add o/r"',
            'eval "npx skills add o/r"',
            'out="$(npx skills add o/r 2>&1)"; echo "$out"',
            "out=`npx skills add o/r`",
            "(cd x && npx skills add o/r)",
            "bash <<'EOF'\nnpx skills add o/r\nEOF",
            "cat <<EOF | sh\nnpx skills add o/r\nEOF",
        ):
            with self.subTest(command=command):
                self.assertEqual(found(command), [("add", ["o/r"])])

    def test_arguments_are_passed_on_untouched(self):
        self.assertEqual(found("npx skills use -s one o/r#v1@two --full-depth"),
                         [("use", ["-s", "one", "o/r#v1@two", "--full-depth"])])

    def test_each_install_is_found(self):
        self.assertEqual(len(found("npx skills add o/r; npx skills add p/q && npx skills use x/y")), 3)

    def test_dry_run_is_still_checked_because_old_versions_ignore_it(self):
        self.assertEqual(found("npx skills@1.7.0 add o/r --dry-run"), [("add", ["o/r", "--dry-run"])])

    def test_version_in_the_command_is_kept(self):
        self.assertEqual(skill_command.find_requests("npx skills@1.4.0 add o/r", "/")[0].package, "skills@1.4.0")


class NotInstalls(unittest.TestCase):
    def test_commands_that_install_nothing(self):
        for command in (
            "ls -la",
            "npm install skills",
            "npx skills find react",
            "npx skills add o/r --list",
            "pnpm --filter skills add zod",
            "npm view add-skill version",
            "yarn workspace skills add zod",
            "cat > README.md <<'EOF'\nDon't forget: npx skills add o/r\nEOF\nbash scripts/lint.sh",
            "npx skills remove tidy",
            "echo npx skills add o/r",
            "# npx skills add o/r\nls",
            "# Copy the skills you have; don't overwrite\nls",
            'git commit -m "document npx skills add o/r"',
            "git commit -m \"$(cat <<'EOF'\nIt's npx skills add o/r\nEOF\n)\"",
            "grep -rn 'npx skills add' docs",
            "cat > notes.md <<'X'\nIt's npx skills add o/r\nX",
            "cat > notes.md <<\\END-1\nIt's npx skills add o/r\nEND-1",
            "echo $'it\\'s skills'",
            "cat ~/.claude/skills/tidy/SKILL.md",
        ):
            with self.subTest(command=command):
                self.assertEqual(found(command), [])


class Folders(unittest.TestCase):
    def cwd(self, command):
        return skill_command.find_requests(command, "/work")[0].cwd

    def test_cd_is_followed_and_ends_with_its_subshell(self):
        self.assertEqual(self.cwd("cd app && npx skills update"), "/work/app")
        self.assertEqual(self.cwd("(cd app) && npx skills update"), "/work")

    def test_relative_paths_become_absolute(self):
        self.assertEqual(found("cd app && npx skills add ./s ../t"), [("add", ["/work/app/s", "/work/t"])])


class CannotTell(unittest.TestCase):
    def test_installs_that_depend_on_something_unknown_raise(self):
        for command in (
            "npx skills add 'o/r",
            "npx skills add $REPO",
            'npx skills add "$(cat repo.txt)"',
            "echo o/r | xargs npx skills add -y",
            'cd "$(git rev-parse --show-toplevel)" && npx skills install',
            "cd $DIR && npx skills add o/r",
            "git clone https://github.com/o/r . && npx skills install",
            "npm install && npx skills sync -y",
            "pushd app && popd && npx skills update",
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                skill_command.find_requests(command, "/work")


if __name__ == "__main__":
    unittest.main()
