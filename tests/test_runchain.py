"""Tests for runchain.py. Standard library only (unittest)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import runchain  # noqa: E402

SCRIPT = ROOT / "runchain.py"


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

def _indent(text: str, n: int) -> str:
    return textwrap.indent(textwrap.dedent(text).strip("\n"), " " * n)


def steps(*parts: str) -> str:
    """Join step snippets, each dedented on its own."""
    return "\n".join(textwrap.dedent(p).strip("\n") for p in parts)


def producer(name: str = "Build", on: str = "push", artifact: str | None = "result") -> str:
    lines = [
        f"name: {name}",
        f"on: {on}",
        "jobs:",
        "  build:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/upload-artifact@v4",
    ]
    if artifact:
        lines += ["        with:", f"          name: {artifact}", "          path: out/"]
    return "\n".join(lines) + "\n"


def consumer(step_text: str, job_head: str = "", workflows: str = "[Build]",
             name: str = "Deploy", top: str = "") -> str:
    head = _indent(job_head, 4) + "\n" if job_head.strip() else ""
    return (
        f"name: {name}\n"
        "on:\n"
        "  workflow_run:\n"
        f"    workflows: {workflows}\n"
        "    types: [completed]\n"
        f"{top}"
        "jobs:\n"
        "  deploy:\n"
        "    runs-on: ubuntu-latest\n"
        f"{head}"
        "    steps:\n"
        f"{_indent(step_text, 6)}\n"
    )


DOWNLOAD_RESULT = """
- uses: actions/download-artifact@v4
  with:
    name: result
    path: meta
"""

READ_SHA = """
- id: meta
  run: |
    echo "sha=$(cat meta/sha)" >> "$GITHUB_OUTPUT"
"""

CHECKOUT_META_SHA = """
- uses: actions/checkout@v4
  with:
    ref: ${{ steps.meta.outputs.sha }}
"""

CHECKOUT_HEAD_SHA = """
- uses: actions/checkout@v4
  with:
    ref: ${{ github.event.workflow_run.head_sha }}
"""

NPM_TEST_WITH_SECRET = """
- run: npm test
  env:
    GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
"""

SECRET_JOB_ENV = """
env:
  DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
"""

READ_TITLE = """
- uses: actions/download-artifact@v4
  with:
    name: result
    path: data
- id: read
  run: |
    echo "title=$(cat data/title.txt)" >> "$GITHUB_OUTPUT"
- run: echo "${{ steps.read.outputs.title }}"
"""

GUARD = "if: github.event.workflow_run.head_repository.full_name == github.repository"


def broken_files() -> dict[str, str]:
    """Fork-PR chain: artifact value picks the checkout, tests run with a secret."""
    return {
        "build.yml": producer(on="pull_request"),
        "deploy.yml": consumer(steps(DOWNLOAD_RESULT, READ_SHA, CHECKOUT_META_SHA,
                                     NPM_TEST_WITH_SECRET)),
    }


def clean_files() -> dict[str, str]:
    """Data-only chain: a named artifact is downloaded and only listed."""
    return {
        "build.yml": producer(on="pull_request", artifact="pr-data"),
        "deploy.yml": consumer(
            steps("""
                - uses: actions/download-artifact@v4
                  with:
                    name: pr-data
                    path: data
                - run: ls data
                  env:
                    GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
            """),
            job_head="permissions:\n  pull-requests: write",
        ),
    }


def medium_only_files() -> dict[str, str]:
    return {"deploy.yml": consumer("- run: echo hi", workflows="[Ghost]")}


# ---------------------------------------------------------------------------
# Base cases
# ---------------------------------------------------------------------------

class RepoCase(unittest.TestCase):
    def repo(self, files: dict[str, str], tree: str = ".github/workflows") -> Path:
        root = Path(tempfile.mkdtemp(prefix="runchain-test-"))
        self.addCleanup(shutil.rmtree, root, True)
        wf_dir = root / tree
        wf_dir.mkdir(parents=True)
        for fname, text in files.items():
            (wf_dir / fname).write_text(text, encoding="utf-8")
        return root

    def scan(self, files: dict[str, str]):
        return runchain.analyze(runchain.load_workflows(self.repo(files)))

    def pairs(self, files: dict[str, str]) -> list[tuple[str, str]]:
        findings, _ = self.scan(files)
        return sorted((f.severity, f.rule) for f in findings)

    def assertPairs(self, files: dict[str, str], expected: list[tuple[str, str]]) -> None:
        self.assertEqual(self.pairs(files), sorted(expected))

    def parse(self, text: str) -> runchain.Workflow:
        root = self.repo({"wf.yml": text})
        return runchain.parse_workflow(root / ".github" / "workflows" / "wf.yml")


def run_cli(*args) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *[str(a) for a in args]],
        capture_output=True, text=True, timeout=60,
    )


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

class RuleTests(RepoCase):
    def test_broken_fixture_checkout_critical(self):
        pairs = self.pairs(broken_files())
        self.assertIn(("CRITICAL", "ARTIFACT-CHECKOUT"), pairs)

    def test_broken_fixture_exec_critical(self):
        pairs = self.pairs(broken_files())
        self.assertIn(("CRITICAL", "ARTIFACT-EXEC"), pairs)

    def test_clean_fixture_has_zero_findings(self):
        findings, chains = self.scan(clean_files())
        self.assertEqual(findings, [])
        self.assertEqual(len(chains), 1)

    def test_unmatched_producer_medium(self):
        findings, chains = self.scan(medium_only_files())
        self.assertEqual([(f.severity, f.rule) for f in findings],
                         [("MEDIUM", "UNMATCHED-PRODUCER")])
        self.assertIn("Ghost", findings[0].message)
        self.assertEqual(findings[0].line, 4)
        self.assertEqual(chains, [])

    def test_artifact_mismatch_medium(self):
        files = {
            "build.yml": producer(artifact="result"),
            "deploy.yml": consumer("""
                - uses: actions/download-artifact@v4
                  with:
                    name: missing
            """),
        }
        findings, _ = self.scan(files)
        self.assertEqual([(f.severity, f.rule) for f in findings],
                         [("MEDIUM", "ARTIFACT-MISMATCH")])
        self.assertIn("missing", findings[0].message)

    def test_download_all_medium(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps("- uses: actions/download-artifact@v4",
                                         "- run: echo done")),
        }
        self.assertPairs(files, [("MEDIUM", "DOWNLOAD-ALL")])

    def test_download_all_high_with_secret(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps("- uses: actions/download-artifact@v4",
                                         "- run: echo done"),
                                   job_head=SECRET_JOB_ENV),
        }
        self.assertPairs(files, [("HIGH", "DOWNLOAD-ALL")])

    def test_head_sha_checkout_exec_secret_critical(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(CHECKOUT_HEAD_SHA, """
                - run: npm ci
                  env:
                    NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
            """)),
        }
        self.assertPairs(files, [("CRITICAL", "ARTIFACT-CHECKOUT"),
                                 ("CRITICAL", "ARTIFACT-EXEC")])

    def test_tainted_checkout_without_secret_or_write_high(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(CHECKOUT_HEAD_SHA, "- run: npm test")),
        }
        self.assertPairs(files, [("HIGH", "ARTIFACT-CHECKOUT")])

    def test_allow_unsafe_pr_checkout_critical(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer("""
                - uses: actions/checkout@v4
                  with:
                    ref: ${{ github.event.workflow_run.head_sha }}
                    allow-unsafe-pr-checkout: true
            """),
        }
        self.assertPairs(files, [("CRITICAL", "ARTIFACT-CHECKOUT")])

    def test_artifact_shell_high(self):
        files = {"build.yml": producer(), "deploy.yml": consumer(READ_TITLE)}
        self.assertPairs(files, [("HIGH", "ARTIFACT-SHELL")])

    def test_artifact_shell_critical_with_secret(self):
        files = {"build.yml": producer(),
                 "deploy.yml": consumer(READ_TITLE, job_head=SECRET_JOB_ENV)}
        self.assertPairs(files, [("CRITICAL", "ARTIFACT-SHELL")])

    def test_exec_with_write_permission_only_high(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(DOWNLOAD_RESULT, "- run: npm test"),
                                   job_head="permissions:\n  contents: write"),
        }
        self.assertPairs(files, [("HIGH", "ARTIFACT-EXEC")])

    def test_exec_without_secret_or_write_no_finding(self):
        for head in ("", "permissions:\n  contents: read"):
            with self.subTest(job_head=head):
                files = {
                    "build.yml": producer(),
                    "deploy.yml": consumer(steps(DOWNLOAD_RESULT, "- run: npm test"),
                                           job_head=head),
                }
                self.assertPairs(files, [])

    def test_workflow_level_write_all_exec_high(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(DOWNLOAD_RESULT, "- run: npm test"),
                                   top="permissions: write-all\n"),
        }
        self.assertPairs(files, [("HIGH", "ARTIFACT-EXEC")])

    def test_same_repo_guard_downgrades_to_low(self):
        files = {
            "build.yml": producer(on="pull_request"),
            "deploy.yml": consumer(steps(CHECKOUT_HEAD_SHA, """
                - run: npm ci
                  env:
                    NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
            """), job_head=GUARD),
        }
        findings, _ = self.scan(files)
        pairs = sorted((f.severity, f.rule) for f in findings)
        self.assertEqual(pairs, [("LOW", "ARTIFACT-CHECKOUT"), ("LOW", "ARTIFACT-EXEC")])
        self.assertTrue(all("guarded to same-repo" in f.message for f in findings))

    def test_unguarded_chain_low_for_pull_request_producer(self):
        pairs = self.pairs(broken_files())
        self.assertIn(("LOW", "UNGUARDED-CHAIN"), pairs)

    def test_no_unguarded_chain_for_push_producer(self):
        files = {
            "build.yml": producer(on="push"),
            "deploy.yml": consumer(steps(CHECKOUT_HEAD_SHA, "- run: npm test")),
        }
        self.assertNotIn("UNGUARDED-CHAIN", [r for _, r in self.pairs(files)])

    def test_environment_makes_checkout_critical(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(CHECKOUT_HEAD_SHA, job_head="environment: production"),
        }
        self.assertPairs(files, [("CRITICAL", "ARTIFACT-CHECKOUT")])

    def test_producer_matched_case_insensitively(self):
        files = {
            "build.yml": producer(name="Build"),
            "deploy.yml": consumer("- run: echo hi", workflows="[build]"),
        }
        findings, chains = self.scan(files)
        self.assertEqual(findings, [])
        self.assertEqual(chains[0]["producer"], "Build")

    def test_producer_matched_by_filename_stem(self):
        for ref in ("ci", "ci.yml", "CI"):
            with self.subTest(workflows=ref):
                files = {
                    "ci.yml": producer(name="Continuous Integration"),
                    "deploy.yml": consumer("- run: echo hi", workflows=f"[{ref}]"),
                }
                findings, chains = self.scan(files)
                self.assertEqual(findings, [])
                self.assertEqual(chains[0]["producer"], "Continuous Integration")

    def test_unnamed_producer_matched_by_file_name(self):
        text = producer().replace("name: Build\n", "", 1)
        files = {
            "build.yml": text,
            "deploy.yml": consumer("- run: echo hi", workflows="[build]"),
        }
        findings, chains = self.scan(files)
        self.assertEqual(findings, [])
        self.assertEqual(chains[0]["producer"], "build.yml")

    def test_default_artifact_name(self):
        files = {
            "build.yml": producer(artifact=None),
            "deploy.yml": consumer("""
                - uses: actions/download-artifact@v4
                  with:
                    name: artifact
            """),
        }
        findings, chains = self.scan(files)
        self.assertEqual(findings, [])
        self.assertEqual(chains[0]["artifacts"], ["artifact"])

    def test_default_upload_name_does_not_match_other_name(self):
        files = {
            "build.yml": producer(artifact=None),
            "deploy.yml": consumer("""
                - uses: actions/download-artifact@v4
                  with:
                    name: result
            """),
        }
        self.assertPairs(files, [("MEDIUM", "ARTIFACT-MISMATCH")])

    def test_pattern_download_no_mismatch(self):
        files = {
            "build.yml": producer(artifact="other"),
            "deploy.yml": consumer("""
                - uses: actions/download-artifact@v4
                  with:
                    pattern: result-*
                    merge-multiple: true
            """),
        }
        findings, chains = self.scan(files)
        self.assertEqual(findings, [])
        self.assertEqual(chains[0]["artifacts"], [])

    def test_env_taint_into_checkout(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(DOWNLOAD_RESULT, READ_SHA, """
                - run: echo prepared
                  env:
                    TARGET: ${{ steps.meta.outputs.sha }}
                - uses: actions/checkout@v4
                  with:
                    ref: ${{ env.TARGET }}
            """)),
        }
        self.assertPairs(files, [("HIGH", "ARTIFACT-CHECKOUT")])

    def test_github_env_taint(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(DOWNLOAD_RESULT, """
                - run: |
                    echo "TARGET_SHA=$(cat meta/sha)" >> "$GITHUB_ENV"
                - uses: actions/checkout@v4
                  with:
                    ref: ${{ env.TARGET_SHA }}
            """), job_head=SECRET_JOB_ENV),
        }
        self.assertPairs(files, [("CRITICAL", "ARTIFACT-CHECKOUT")])

    def test_validated_number_is_clean(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(DOWNLOAD_RESULT, """
                - id: meta
                  run: |
                    PR=$(cat meta/pr)
                    [[ "$PR" =~ ^[0-9]+$ ]] || exit 1
                    echo "pr=$PR" >> "$GITHUB_OUTPUT"
                - run: echo "Commenting on ${{ steps.meta.outputs.pr }}"
            """), job_head=SECRET_JOB_ENV),
        }
        self.assertPairs(files, [])

    def test_unvalidated_number_is_flagged(self):
        files = {
            "build.yml": producer(),
            "deploy.yml": consumer(steps(DOWNLOAD_RESULT, """
                - id: meta
                  run: |
                    PR=$(cat meta/pr)
                    echo "pr=$PR" >> "$GITHUB_OUTPUT"
                - run: echo "Commenting on ${{ steps.meta.outputs.pr }}"
            """), job_head=SECRET_JOB_ENV),
        }
        self.assertPairs(files, [("CRITICAL", "ARTIFACT-SHELL")])

    def test_quoted_workflow_name_with_colon_resolves(self):
        files = {
            "build.yml": producer(name='"CI: build"'),
            "deploy.yml": consumer("- run: echo hi", workflows='["CI: build"]'),
        }
        findings, chains = self.scan(files)
        self.assertEqual(findings, [])
        self.assertEqual(chains[0]["producer"], "CI: build")


class ChainTests(RepoCase):
    TWO_UPLOADS = textwrap.dedent("""\
        name: Build
        on: push
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/upload-artifact@v4
                with:
                  name: alpha
              - uses: actions/upload-artifact@v4
                with:
                  name: beta
    """)

    def test_chain_artifacts_matched_list(self):
        files = {
            "build.yml": self.TWO_UPLOADS,
            "deploy.yml": consumer("""
                - uses: actions/download-artifact@v4
                  with:
                    name: alpha
            """),
        }
        _, chains = self.scan(files)
        self.assertEqual(chains, [{"producer": "Build", "consumer": "Deploy",
                                   "artifacts": ["alpha"], "jobs": ["deploy"]}])

    def test_chain_artifacts_wildcard_lists_everything(self):
        files = {
            "build.yml": self.TWO_UPLOADS,
            "deploy.yml": consumer("- uses: actions/download-artifact@v4"),
        }
        _, chains = self.scan(files)
        self.assertEqual(chains[0]["artifacts"], ["alpha", "beta"])

    def test_chain_ignores_unlisted_artifacts(self):
        files = {
            "build.yml": self.TWO_UPLOADS,
            "deploy.yml": consumer("""
                - uses: actions/download-artifact@v4
                  with:
                    name: gamma
            """),
        }
        _, chains = self.scan(files)
        self.assertEqual(chains[0]["artifacts"], [])


# ---------------------------------------------------------------------------
# Parser and helpers
# ---------------------------------------------------------------------------

class ParserTests(RepoCase):
    def test_flow_list_triggers(self):
        wf = self.parse("on: [push, workflow_run]\njobs:\n  a:\n    steps:\n      - run: echo hi\n")
        self.assertEqual(wf.triggers, {"push", "workflow_run"})

    def test_block_list_triggers(self):
        wf = self.parse("on:\n  - push\n  - pull_request\njobs: {}\n")
        self.assertEqual(wf.triggers, {"push", "pull_request"})

    def test_flow_map_trigger_with_workflow_run(self):
        wf = self.parse(
            "on: {push: {branches: [main]}, "
            "workflow_run: {workflows: [Build], types: [completed]}}\n"
        )
        self.assertEqual(wf.triggers, {"push", "workflow_run"})
        self.assertEqual(wf.workflow_run_names, ["Build"])
        self.assertEqual(wf.workflow_run_types, ["completed"])

    def test_block_scalar_run(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            jobs:
              a:
                steps:
                  - run: |
                      echo a
                      echo b
        """))
        self.assertEqual(wf.jobs[0].steps[0].run_text, "echo a\necho b\n")

    def test_block_scalar_styles(self):
        data = runchain.parse_yaml("a: |-\n  x\n  y\nb: >\n  one\n  two\nc: |\n  z\n")
        self.assertEqual(data["a"], "x\ny")
        self.assertEqual(data["b"], "one two\n")
        self.assertEqual(data["c"], "z\n")

    def test_quoted_name_with_colon(self):
        wf = self.parse(textwrap.dedent("""\
            name: "CI: build"
            on: push
            jobs:
              a:
                steps:
                  - name: "Run: tests"
                    run: echo hi
        """))
        self.assertEqual(wf.name, "CI: build")
        self.assertEqual(wf.jobs[0].steps[0].name, "Run: tests")

    def test_name_defaults_to_file_name(self):
        wf = self.parse("on: push\njobs: {}\n")
        self.assertEqual(wf.name, "wf.yml")

    def test_on_as_string(self):
        wf = self.parse("on: workflow_run\njobs: {}\n")
        self.assertEqual(wf.triggers, {"workflow_run"})
        self.assertEqual(wf.workflow_run_names, [])
        wf = self.parse("on: push\njobs: {}\n")
        self.assertEqual(wf.triggers, {"push"})

    def test_permissions_write_all(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            permissions: write-all
            jobs:
              a:
                steps:
                  - run: echo hi
        """))
        self.assertEqual(wf.top_permissions, "write-all")
        self.assertEqual(runchain.job_write_permissions(wf.jobs[0], wf), ["write-all"])

    def test_permissions_read_all_gives_no_write(self):
        wf = self.parse("on: push\npermissions: read-all\njobs:\n  a:\n    steps:\n      - run: echo hi\n")
        self.assertEqual(runchain.job_write_permissions(wf.jobs[0], wf), [])

    def test_permissions_empty_map(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            permissions: {}
            jobs:
              a:
                steps:
                  - run: echo hi
        """))
        self.assertEqual(wf.top_permissions, {})
        self.assertEqual(runchain.job_write_permissions(wf.jobs[0], wf), [])

    def test_job_empty_permissions_override_workflow_write_all(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            permissions: write-all
            jobs:
              a:
                permissions: {}
                steps:
                  - run: echo hi
        """))
        self.assertEqual(wf.jobs[0].permissions, {})
        self.assertEqual(runchain.job_write_permissions(wf.jobs[0], wf), [])

    def test_unset_permissions_report_none(self):
        wf = self.parse("on: push\njobs:\n  a:\n    steps:\n      - run: echo hi\n")
        self.assertIsNone(runchain.effective_permissions(wf.jobs[0], wf))
        self.assertEqual(runchain.job_write_permissions(wf.jobs[0], wf), [])

    def test_nested_with_and_env(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            jobs:
              a:
                steps:
                  - uses: actions/checkout@v4
                    with:
                      repository: org/repo
                      ref: main
                    env:
                      FOO: bar
        """))
        step = wf.jobs[0].steps[0]
        self.assertEqual(step.uses, "actions/checkout@v4")
        self.assertEqual(step.with_map, {"repository": "org/repo", "ref": "main"})
        self.assertEqual(step.env, {"FOO": "bar"})
        self.assertEqual(runchain.checkout_ref_repo(step), ("org/repo", "main"))

    def test_comments_are_stripped(self):
        wf = self.parse("on: push  # trigger\njobs:\n  a:  # job\n    steps:\n      - run: echo hi # say hi\n")
        self.assertEqual(wf.triggers, {"push"})
        self.assertEqual(wf.jobs[0].steps[0].run_text, "echo hi")

    def test_discovery_finds_nested_repo(self):
        root = self.repo({"x.yml": "on: push\njobs: {}\n"}, tree="sub/.github/workflows")
        found = runchain.load_workflows(root)
        self.assertEqual([w.path.name for w in found], ["x.yml"])

    def test_secret_names_in_names_only(self):
        text = "${{ secrets.FOO }} ${{ secrets['BAR'] }} ${{ secrets.FOO }}"
        self.assertEqual(runchain.secret_names_in(text), ["FOO", "BAR"])
        self.assertEqual(runchain.secret_names_in(None), [])
        self.assertEqual(runchain.secret_names_in("no secrets here"), [])

    def test_job_secret_names_cover_every_field_in_order(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            env:
              A: ${{ secrets.TOP }}
            jobs:
              a:
                env:
                  B: ${{ secrets.JOB }}
                steps:
                  - uses: some/action@v1
                    with:
                      token: ${{ secrets.W }}
                    env:
                      X: ${{ secrets.E }}
                    run: echo ${{ secrets.R }}
        """))
        self.assertEqual(runchain.job_secret_names(wf.jobs[0], wf),
                         ["TOP", "JOB", "W", "E", "R"])

    def test_github_token_excluded_unless_asked(self):
        wf = self.parse(textwrap.dedent("""\
            on: push
            jobs:
              a:
                steps:
                  - run: echo ${{ secrets.GITHUB_TOKEN }}
        """))
        job = wf.jobs[0]
        self.assertEqual(runchain.job_secret_names(job, wf), [])
        self.assertEqual(runchain.job_secret_names(job, wf, include_github_token=True),
                         ["GITHUB_TOKEN"])

    def test_malformed_yaml_raises(self):
        with self.assertRaises(runchain.YamlError):
            runchain.parse_yaml("on: [push\n")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class CliTests(RepoCase):
    def test_broken_fixture_exits_1(self):
        res = run_cli(self.repo(broken_files()))
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertIn("CRITICAL [ARTIFACT-CHECKOUT]", res.stdout)
        self.assertIn("CRITICAL [ARTIFACT-EXEC]", res.stdout)
        self.assertIn("VERDICT: EXPOSED", res.stdout)

    def test_clean_fixture_exits_0(self):
        res = run_cli(self.repo(clean_files()))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("chain: Build -> artifact(pr-data) -> Deploy", res.stdout)
        self.assertIn("VERDICT: CLEAN", res.stdout)

    def test_json_output_shape(self):
        res = run_cli(self.repo(broken_files()), "--json")
        self.assertEqual(res.returncode, 1, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(set(data), {"workflows", "chains", "findings", "verdict", "counts"})
        self.assertEqual(data["workflows"], 2)
        self.assertEqual(data["verdict"], "EXPOSED")
        self.assertEqual(set(data["counts"]), {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
        self.assertEqual(data["counts"]["CRITICAL"], 2)
        self.assertEqual(set(data["chains"][0]),
                         {"producer", "consumer", "artifacts", "jobs"})
        for finding in data["findings"]:
            self.assertEqual(set(finding),
                             {"severity", "rule", "file", "job", "line", "message", "chain"})

    def test_json_clean_verdict(self):
        res = run_cli(self.repo(clean_files()), "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["verdict"], "CLEAN")
        self.assertEqual(data["findings"], [])

    def test_quiet_prints_findings_and_verdict_only(self):
        res = run_cli(self.repo(clean_files()), "--quiet")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "VERDICT: CLEAN\n")
        res = run_cli(self.repo(broken_files()), "--quiet")
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("workflow(s)", res.stdout)
        self.assertNotIn("chain:", res.stdout)
        self.assertIn("CRITICAL", res.stdout)

    def test_strict_exits_1_on_medium(self):
        repo = self.repo(medium_only_files())
        plain = run_cli(repo)
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertIn("VERDICT: REVIEW (0 CRITICAL, 0 HIGH, 1 MEDIUM, 0 LOW)", plain.stdout)
        strict = run_cli(repo, "--strict")
        self.assertEqual(strict.returncode, 1)

    def test_no_workflows_exits_2(self):
        empty = Path(tempfile.mkdtemp(prefix="runchain-empty-"))
        self.addCleanup(shutil.rmtree, empty, True)
        res = run_cli(empty)
        self.assertEqual(res.returncode, 2)
        self.assertIn("no workflow files found", res.stderr)

    def test_missing_path_exits_2(self):
        res = run_cli(Path(tempfile.gettempdir()) / "runchain-does-not-exist-xyz")
        self.assertEqual(res.returncode, 2)
        self.assertIn("runchain: error", res.stderr)

    def test_malformed_yaml_exits_2(self):
        res = run_cli(self.repo({"bad.yml": "on: [push\n"}))
        self.assertEqual(res.returncode, 2)
        self.assertIn("runchain: error", res.stderr)

    def test_version(self):
        res = run_cli("--version")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), f"runchain {runchain.__version__}")

    def test_single_file_argument(self):
        root = self.repo(broken_files())
        res = run_cli(root / ".github" / "workflows" / "deploy.yml")
        self.assertEqual(res.returncode, 1)
        self.assertIn("UNMATCHED-PRODUCER", res.stdout)

    def test_secret_values_never_printed(self):
        literal = "hunter2-visible-value"
        files = {
            "build.yml": producer(on="pull_request"),
            "deploy.yml": consumer(steps(CHECKOUT_HEAD_SHA, f"""
                - run: npm ci
                  env:
                    API_KEY: ${{{{ secrets.API_KEY }}}}
                    LITERAL_PW: {literal}
            """)),
        }
        repo = self.repo(files)
        for extra in ((), ("--json",), ("--quiet",)):
            with self.subTest(extra=extra):
                res = run_cli(repo, *extra)
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertNotIn(literal, res.stdout)
                self.assertNotIn(literal, res.stderr)


if __name__ == "__main__":
    unittest.main()
