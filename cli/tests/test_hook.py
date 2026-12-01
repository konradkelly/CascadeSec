"""`cascadesec hook` and .pre-commit-hooks.yaml (cli-spec §7): which files
it judges, and that the manifest pre-commit reads agrees with what the
scanner admits. Docker is faked at the subprocess boundary; a real
pre-commit run is recorded in cli-spec §7."""

import ast
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from cascadesec import hook
from cascadesec import main as cli
from conftest import Scanner

REPO = Path(__file__).resolve().parents[2]


def finding(fp, file, severity="HIGH"):
    return {"fingerprint": fp, "source": "trivy", "rule_id": "AWS-0086", "file": file,
            "line_range": [1, 1], "severity": severity, "candidates": []}


class FakeDocker:
    def __init__(self, findings=(), errors=(), apps=()):
        self.result = {"scanned_files": 3, "findings": list(findings), "scan_errors": list(errors),
                       "unscanned_apps": list(apps)}
        self.calls = []

    def __call__(self, cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        self.calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, json.dumps(self.result), "")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """Not a repository (an empty .git), so there is no earlier version and
    the hook judges the changed files themselves. git_repo is the real one."""
    (tmp_path / ".git").mkdir()
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    monkeypatch.setattr("cascadesec.scan.shutil.which", lambda name: "/usr/bin/docker")
    return tmp_path


def run(argv, repo, docker):
    out = io.StringIO()
    code = cli.main(argv, stdout=out, env={"CASCADESEC_SCANNER_IMAGE": "img:1"}, cwd=repo, run=docker)
    return code, out.getvalue()


def test_it_scans_the_changed_files_directories_and_judges_only_the_files(repo):
    docker = FakeDocker([finding("a", "infra/s3.tf"), finding("b", "infra/other.tf"), finding("c", "main.tf")])
    code, out = run(["--format", "json", "hook", "infra/s3.tf", "main.tf"], repo, docker)

    result = json.loads(out)
    assert code == 1
    assert sorted(f["fingerprint"] for f in result["findings"]) == ["a", "c"]
    assert result["outside_changes_count"] == 1          # other.tf: in the directory, not changed
    (cmd,) = docker.calls
    assert [cmd[i + 1] for i, x in enumerate(cmd) if x == "--only-dir"] == [".", "infra"]
    assert cmd[cmd.index("--network") + 1] == "none"


def test_a_baselined_finding_in_a_changed_file_does_not_block(repo):
    (repo / ".cascadesec-baseline.json").write_text(json.dumps(
        {"version": 1, "scanner_image": "img:1", "findings": [{"fingerprint": "a"}]}))
    code, out = run(["--format", "json", "hook", "s3.tf"], repo, FakeDocker([finding("a", "s3.tf")]))
    assert code == 0
    assert json.loads(out)["baselined_count"] == 1


def test_unrated_findings_do_not_block_unless_asked(repo):
    """C13: the hook leaves findings with no severity out by default, as
    scan does, and blocks on them with --unrated count."""
    unrated = finding("u", "s3.tf", severity="UNKNOWN")
    code, out = run(["--format", "json", "hook", "s3.tf"], repo, FakeDocker([unrated]))
    assert (code, json.loads(out)["unrated_count"]) == (0, 1)

    code, out = run(["--format", "json", "hook", "--unrated", "count", "s3.tf"], repo, FakeDocker([unrated]))
    assert (code, json.loads(out)["unrated"]) == (1, "count")


def test_a_changed_file_that_does_not_parse_blocks(repo):
    code, _ = run(["hook", "bad.tf"], repo, FakeDocker(errors=["bad.tf", "untouched.tf"]))
    assert code == 3


def test_an_app_blocks_only_when_a_changed_file_is_inside_it(repo):
    apps = [{"path": "infra", "kind": "helm", "reason": "r"}]
    assert run(["hook", "infra/values.yaml"], repo, FakeDocker(apps=apps))[0] == 3
    assert run(["hook", "main.tf"], repo, FakeDocker(apps=apps))[0] == 0


def test_no_files_is_a_pass_without_docker(repo):
    docker = FakeDocker()
    code, out = run(["--format", "table", "hook"], repo, docker)
    assert (code, out, docker.calls) == (0, "", [])


def test_a_file_outside_the_repository_is_refused(repo, tmp_path):
    code, _ = run(["hook", "../elsewhere.tf"], repo, FakeDocker())
    assert code == 2


def test_the_table_says_what_to_do_when_it_blocks(repo):
    _, out = run(["--format", "table", "hook", "s3.tf"], repo, FakeDocker([finding("a", "s3.tf")]))
    assert "checked 1 changed file" in out
    assert "cascadesec baseline" in out and "--no-verify" in out


def test_directories_are_posix_and_include_the_root():
    assert hook.directories({"main.tf", "infra/a.tf", "infra/b.tf", "k8s/x/y.yaml"}) == [".", "infra", "k8s/x"]


# ---------- the manifest pre-commit reads ----------

def manifest():
    return (REPO / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")


def hooks():
    """{id: the hook's block of lines}, split on the manifest's `- id:` lines
    (no YAML parser in the test dependencies)."""
    blocks = re.split(r"^- id: ", manifest(), flags=re.M)[1:]
    return {b.split("\n", 1)[0].strip(): b for b in blocks}


def field(block, name):
    return re.search(rf"^\s*{name}: (.+)$", block, re.M).group(1).strip()


def test_both_hooks_run_serially_on_push_with_the_file_names():
    found = hooks()
    assert set(found) == {"cascadesec", "cascadesec-docker"}
    assert field(found["cascadesec"], "entry") == "cascadesec hook"
    assert field(found["cascadesec-docker"], "language") == "docker_image"
    for block in found.values():
        assert field(block, "pass_filenames") == "true"
        assert field(block, "require_serial") == "true"
        assert field(block, "stages") == "[pre-push]"
    assert field(found["cascadesec"], "files") == field(found["cascadesec-docker"], "files")


def test_the_manifest_matches_what_the_scanner_admits():
    """A suffix the scanner admits and the hook's pattern misses would let a
    change through unscanned; the reverse would run Docker for nothing."""
    pattern = re.compile(field(hooks()["cascadesec"], "files"))
    source = (REPO / "lambda" / "iac-scanner" / "handler.py").read_text(encoding="utf-8")
    suffixes = ast.literal_eval(re.search(r"^SNAPSHOT_SUFFIXES = (\(.*?\))", source, re.S | re.M).group(1))
    for suffix in (*suffixes, ".json", ".template"):              # admitted, or sniffed
        assert pattern.search("dir/file" + suffix), suffix
    for other in ("main.py", "README.md", "lib/stack.ts", "notes.txt"):
        assert not pattern.search(other), other


def test_the_docker_hook_is_isolated_pinned_and_told_the_push_range():
    """pre-commit appends the entry to its own `docker run`: --network none
    keeps the scan offline, the two refs let the hook compare with the
    version before the push, and the image is named by digest, which a tag
    is not, so a rev of this repository always runs the same image."""
    tokens = field(hooks()["cascadesec-docker"], "entry").split()
    assert tokens[:2] == ["--network", "none"]
    assert " ".join(tokens[2:6]) == "-e PRE_COMMIT_FROM_REF -e PRE_COMMIT_TO_REF"
    assert re.fullmatch(r"ghcr\.io/konradkelly/cascadesec-hook@sha256:[0-9a-f]{64}", tokens[-1])
    assert len(tokens) == 7


def test_the_hook_image_is_built_on_the_scanner_the_cli_pins():
    """Both hooks then scan with the same tools at the same versions: the
    installed one starts SCANNER_IMAGE, and the docker one runs an image
    built FROM it. The manifest names the base its hook image was built on.
    A publish bumps all three or none."""
    from cascadesec import scan as scanning

    dockerfile = (REPO / "cli" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^ARG SCANNER_IMAGE=(\S+)$", dockerfile, re.M).group(1) == scanning.SCANNER_IMAGE
    assert re.search(r"^FROM \$\{SCANNER_IMAGE\}$", dockerfile, re.M)
    built_on = re.findall(r"ghcr\.io/konradkelly/cascadesec-scanner@sha256:[0-9a-f]{64}",
                          hooks()["cascadesec-docker"])
    assert built_on == [scanning.SCANNER_IMAGE]


def test_the_hook_prints_the_table_even_without_a_terminal(repo):
    """pre-commit captures output, so it is never a TTY; a person reads it."""
    _, out = run(["hook", "s3.tf"], repo, FakeDocker([finding("a", "s3.tf")]))
    assert out.startswith("CascadeSec checked")
    _, out = run(["--format", "json", "hook", "s3.tf"], repo, FakeDocker([finding("a", "s3.tf")]))
    assert json.loads(out)["exit_code"] == 1


def test_inside_the_image_it_scans_in_process_with_the_same_verdict(repo, monkeypatch):
    """The docker_image hook runs this command in the scanner image, where
    it cannot start a container: it calls local_main directly, and judges
    the result exactly as the installed CLI's hook would."""
    import types

    seen = {}
    fake_local_main = types.SimpleNamespace(
        load_corpus=lambda: "corpus",
        scan=lambda root, corpus, only_dirs: seen.update(root=root, dirs=only_dirs) or {
            "scanned_files": 2, "scan_errors": [], "unscanned_apps": [],
            "findings": [finding("a", "s3.tf"), finding("b", "other.tf")]})
    monkeypatch.setitem(sys.modules, "local_main", fake_local_main)
    docker = FakeDocker()
    out = io.StringIO()
    code = cli.main(["--format", "json", "hook", "s3.tf"], stdout=out,
                    env={"CASCADESEC_IN_IMAGE": "1", "CASCADESEC_SCANNER_IMAGE": "scanner@sha256:1"},
                    cwd=repo, run=docker)

    result = json.loads(out.getvalue())
    assert docker.calls == []                              # no container from inside one
    assert seen["dirs"] == {"."}
    assert code == 1 and [f["fingerprint"] for f in result["findings"]] == ["a"]
    assert result["scanner_image"] == "scanner@sha256:1"     # the base the hook image names


def test_inside_the_image_the_hook_runs_without_keyring(repo):
    """The hook image installs the CLI with --no-deps, so keyring is not there:
    the hook, and everything it imports, must not need it."""
    (repo / "s3.tf").write_text("")
    script = (
        "import json, sys, types\n"
        "sys.modules['keyring'] = None\n"        # any `import keyring` now raises
        "sys.modules['local_main'] = types.SimpleNamespace(load_corpus=lambda: None,\n"
        "    scan=lambda root, corpus, only_dirs: {'scanned_files': 1, 'scan_errors': [],\n"
        "        'unscanned_apps': [], 'findings': []})\n"
        "from cascadesec import main\n"
        "sys.exit(main.main(['--format', 'json', 'hook', 's3.tf'],\n"
        "                   env={'CASCADESEC_IN_IMAGE': '1'}, cwd=sys.argv[1]))\n"
    )
    # The code under test, not whichever copy of the CLI the interpreter has
    # installed, which the child would otherwise import.
    src = str(Path(cli.__file__).resolve().parents[1])
    done = subprocess.run([sys.executable, "-c", script, str(repo)], capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": src})
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["exit_code"] == 0
