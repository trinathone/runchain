# runchain

Join a `workflow_run` consumer to the workflow that feeds it, and flag when artifact values steer a checkout or a shell in a job that holds secrets.

Single file, Python stdlib only, offline, no LLM. Never prints secret values, names only.

## Why: the Dec 18-20, 2026 fork PR campaign

A fork pull request campaign hit public repos with the same two-file shape:

- **google-gemini/gemini-cli.** `Trigger E2E` ran on `pull_request` (no secrets) and uploaded the fork's repo and SHA as an artifact. `chained_e2e.yml` ran on `workflow_run` (secrets available), downloaded that artifact, checked out the fork commit, and ran a test script with `GEMINI_API_KEY` in its env. The encrypted key ended up in a public 812-byte artifact.
- **Genesis-Embodied-AI/genesis-world.** The `Nyx Plugin` workflow had the same shape on Dec 19 and ran twice more on Dec 20.

GitHub's Dec 2, 2026 default block on `pull_request_target` does not cover `workflow_run`.

Sources:

- https://corgea.com/research/massimotest2028-fork-pull-request-ci-preview-secret-theft-december-2026
- https://stepsecurity.io/blog/massimotest2028-pull-request-ci-attack

Neither file looks wrong alone. The chain is the bug.

## What existing tools miss

- **zizmor `dangerous-triggers`** flags `workflow_run` as a trigger class, so every safe data-only chain gets flagged too.
- **Ban-everything rules** (gha-exploit-guard `EG009`) forbid the bridge outright.

Neither resolves the producer by name, matches artifact names across files, or traces artifact values into checkout or run steps in the secret-bearing job. runchain does the join and lets a validated data-only chain pass clean.

## Install

```
curl -O https://raw.githubusercontent.com/trinathone/runchain/main/runchain.py
python3 runchain.py --version
```

Python 3 stdlib only. Nothing to pip install, no network access at run time.

## Usage

```
python3 runchain.py [flags] <path>
```

`<path>` is a repo root or a directory containing `.github/workflows/`.

| Flag | Effect |
|------|--------|
| `path` | Repo or workflow directory to scan |
| `--json` | Machine-readable output |
| `--quiet` | Print findings and verdict only, skip chain summaries |
| `--strict` | Fail on MEDIUM findings too, not only HIGH and CRITICAL |
| `--version` | Print version and exit |

| Exit code | Meaning |
|-----------|---------|
| 0 | CLEAN |
| 1 | EXPOSED (findings at failing severity) |
| 2 | Usage or parse error |

## Demo

```
$ python3 runchain.py fixtures/broken
runchain: 2 workflow(s), 1 chain(s)
chain: Trigger E2E -> artifact(pr-info) -> Testing: E2E (Chained)
CRITICAL [ARTIFACT-CHECKOUT] fixtures/broken/.github/workflows/chained.yml job evals line 26: checkout ref/repository is controlled by the triggering run or an artifact value
CRITICAL [ARTIFACT-EXEC] fixtures/broken/.github/workflows/chained.yml job evals line 31: build/install/test command runs after downloading artifacts or checking out untrusted code with secrets
LOW [UNGUARDED-CHAIN] fixtures/broken/.github/workflows/chained.yml job evals line 9: producer runs on pull_request and this job has no same-repo guard (head_repository == github.repository)
VERDICT: EXPOSED (2 CRITICAL, 0 HIGH, 0 MEDIUM, 1 LOW)
(exit 1)
$ python3 runchain.py fixtures/clean
runchain: 2 workflow(s), 1 chain(s)
chain: CI -> artifact(pr-number) -> Report
VERDICT: CLEAN
(exit 0)
```

## Rules

| Rule | Severity | Fires when |
|------|----------|------------|
| `ARTIFACT-CHECKOUT` | CRITICAL | A checkout `ref` or `repository` comes from the triggering run or an artifact value |
| `ARTIFACT-EXEC` | CRITICAL | A build, install, or test command runs after artifacts are downloaded or untrusted code is checked out, in a job with secrets |
| `ARTIFACT-SHELL` | HIGH | An artifact value is interpolated into a `run:` script |
| `DOWNLOAD-ALL` | MEDIUM | `download-artifact` with no `name`, pulling every artifact the producer uploaded |
| `ARTIFACT-MISMATCH` | MEDIUM | The consumer downloads an artifact name the producer never uploads |
| `UNMATCHED-PRODUCER` | MEDIUM | The `workflows:` entry names no workflow in the scanned repo; reported as unverified, never clean |
| `UNGUARDED-CHAIN` | LOW | The producer runs on `pull_request` and the consumer job has no same-repo guard (`head_repository == github.repository`) |

## Fixing a finding

- **Validate artifact values as data.** Parse the artifact as a number or a strict pattern (`^[0-9]+$`, a 40-hex SHA) before anything uses it. Never feed it to `ref`, `repository`, or a shell.
- **Never check out fork code in the secret job.** If you must build fork code, do it in the unprivileged `pull_request` workflow and pass only results through the artifact.
- **Split the secret job** into its own job behind an environment with required reviewers.
- **Add the same-repo guard:** `if: github.event.workflow_run.head_repository.full_name == github.repository`.
- **Least permissions.** Set `permissions:` explicitly, and scope secrets to the step that needs them, not the job.

## Limits

- Reads a YAML subset. Anchors and aliases are not supported.
- Taint tracking is a step-level heuristic, not data-flow analysis.
- A producer outside the repo is reported as unverified, never clean.
- Environment reviewer settings live in repo settings and are not visible offline, so a split behind a reviewer gate cannot be confirmed from files alone.

## Tests

```
python3 -m unittest discover -s tests
```

65 tests.

## Related tools

- [forkpreview](https://github.com/trinathone/forkpreview)
- [gateword](https://github.com/trinathone/gateword)
- [cileak](https://github.com/trinathone/cileak)
- [envreach](https://github.com/trinathone/envreach)
