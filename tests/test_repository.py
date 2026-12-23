"""
Controlli sul repository, non sul programma: .gitignore e CI devono restare coerenti.

Usano git in una cartella temporanea. Nelle immagini slim di Python git non c'e' e vengono
saltati: in CI li esegue il job "lint".
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# nomi inventati, con contenuto vuoto: conta solo se git li aggiungerebbe
PRIVATE = [
    "before.json",
    "acme.json",
    "report.html",
    "acme.html",
    "trail.json.gz",
    "events.jsonl",
    "key.pem",
    ".env",
]
LEGITIMATE = [
    "examples/sample-trail.json",
    "docs/iam-policy.md",
]


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class GitignoreTests(unittest.TestCase):
    """AWS-01: un risultato vero non deve finire in un commit con "git add ."."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name) / "repo"
        self.repo.mkdir()
        # niente configurazione personale: un excludesFile globale falserebbe il risultato
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(HOME=temporary.name, XDG_CONFIG_HOME=temporary.name, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q")
        shutil.copy(ROOT / ".gitignore", self.repo)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def committable(self, names):
        for name in names:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")
        listed = self.git("ls-files", "--others", "--exclude-standard").splitlines()
        return sorted(set(listed) - {".gitignore"})

    def test_results_are_ignored_in_any_folder(self):
        names = [folder + name for name in PRIVATE for folder in ("", "clients/acme/")]
        names.append("private/anything.txt")
        self.assertEqual(self.committable(names), [])

    def test_project_files_are_not_ignored(self):
        self.assertEqual(self.committable(LEGITIMATE), sorted(LEGITIMATE))

    def test_every_file_of_this_repository_can_be_committed(self):
        if not (ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        tracked = subprocess.run(["git", "-c", f"safe.directory={ROOT}", "ls-files"], cwd=ROOT, check=True,
                                 capture_output=True, text=True).stdout.splitlines()
        expected = sorted(set(tracked) - {".gitignore"})
        self.assertEqual(self.committable(expected), expected)


class ContinuousIntegrationTests(unittest.TestCase):
    """CI-01: cio' che la CI esegue deve essere fissato, altrimenti domani e' un altro programma."""

    WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

    def test_actions_are_pinned_to_a_commit(self):
        self.assertTrue(self.WORKFLOWS)
        for workflow in self.WORKFLOWS:
            for line in re.findall(r"uses:\s*(.+)", workflow.read_text("utf-8")):
                with self.subTest(workflow=workflow.name, uses=line):
                    self.assertRegex(line, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+# v\d+\.\d+\.\d+$")

    def test_installed_packages_have_an_exact_version(self):
        for workflow in self.WORKFLOWS:
            for line in re.findall(r"pip (?:install|download) (.+)", workflow.read_text("utf-8")):
                with self.subTest(workflow=workflow.name, install=line):
                    listed = re.search(r"-r (\S+)", line)
                    if not listed:
                        self.assertRegex(line, r"^[\w-]+==\d+(\.\d+)+$")
                        continue
                    path = ROOT / listed.group(1).replace("bundle/requirements.txt", ".github/requirements-audit.txt")
                    names = [r for r in path.read_text("utf-8").splitlines() if re.match(r"[A-Za-z]", r)]
                    self.assertTrue(names)
                    for requirement in names:
                        self.assertRegex(requirement, r"^[\w.-]+==\d[\w.]*( ; .+)?( \\)?$")


if __name__ == "__main__":
    unittest.main()
