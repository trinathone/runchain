#!/usr/bin/env python3
"""runchain: find workflow_run chains that carry untrusted artifact data into
a secret-bearing job.

Part 1: a small YAML-subset parser, the workflow model and the helper
predicates. Part 2: the chain resolver, the rules and the CLI. Standard
library only.

Parser scope: block mappings and sequences, flow lists and maps, quoted and
plain scalars, | and > block scalars, comments, multi-line plain scalars.
Not supported: anchors, aliases, tags, multi-document files, complex keys.
Plain scalars stay strings (only empty, ~ and null become None).
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator


class YamlError(ValueError):
    """Raised when the YAML subset parser cannot read a file."""


# ---------------------------------------------------------------------------
# YAML subset parser
# ---------------------------------------------------------------------------

class LMap(dict):
    """Mapping that remembers the 1-based source line of each key."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: dict[str, int] = {}


class LSeq(list):
    """Sequence that remembers the 1-based source line of each item."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[int] = []


def _structural(text: str) -> Iterator[tuple[int, str, int]]:
    """Yield (index, char, flow depth) for chars outside quotes and ${{ }}."""
    i, n, depth, quote = 0, len(text), 0, ""
    while i < n:
        ch = text[i]
        if quote:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                if quote == "'" and text[i + 1:i + 2] == "'":
                    i += 2
                    continue
                quote = ""
            i += 1
            continue
        if text.startswith("${{", i):
            end = text.find("}}", i)
            i = n if end < 0 else end + 2
            continue
        if ch in "\"'" and (i == 0 or text[i - 1] in " \t[{,"):
            quote = ch
            i += 1
            continue
        yield i, ch, depth
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1


def _strip_comment(line: str) -> str:
    for i, ch, _ in _structural(line):
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _find_colon(text: str) -> int:
    """Index of the key/value colon (followed by space or end), or -1."""
    for i, ch, depth in _structural(text):
        if ch == ":" and depth == 0 and (i + 1 == len(text) or text[i + 1] in " \t"):
            return i
    return -1


def _flow_open(text: str) -> bool:
    depth = 0
    for _, ch, _ in _structural(text):
        depth += (ch in "[{") - (ch in "]}")
    return depth > 0


def _skip_ws(s: str, i: int) -> int:
    while i < len(s) and s[i] in " \t\r\n":
        i += 1
    return i


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", '"': '"', "\\": "\\", "/": "/"}


def _quoted(s: str, i: int) -> tuple[str, int]:
    quote, i, out = s[i], i + 1, []
    while i < len(s):
        ch = s[i]
        if quote == '"' and ch == "\\" and i + 1 < len(s):
            out.append(_ESCAPES.get(s[i + 1], s[i + 1]))
            i += 2
        elif ch == quote:
            if quote == "'" and s[i + 1:i + 2] == "'":
                out.append("'")
                i += 2
            else:
                return "".join(out), i + 1
        else:
            out.append(ch)
            i += 1
    raise YamlError("unterminated quoted string")


def _flow(s: str, i: int) -> tuple[Any, int]:
    """Parse one flow value (list, map, quoted or plain) starting at s[i]."""
    i = _skip_ws(s, i)
    c = s[i] if i < len(s) else ""
    if c == "[":
        seq: list[Any] = []
        i += 1
        while True:
            i = _skip_ws(s, i)
            if i >= len(s):
                raise YamlError("unterminated flow sequence")
            if s[i] == "]":
                return seq, i + 1
            if s[i] == ",":
                i += 1
                continue
            item, nxt = _flow(s, i)
            if nxt == i:
                raise YamlError("bad flow sequence")
            seq.append(item)
            i = nxt
    if c == "{":
        mapping: dict[str, Any] = {}
        i += 1
        while True:
            i = _skip_ws(s, i)
            if i >= len(s):
                raise YamlError("unterminated flow mapping")
            if s[i] == "}":
                return mapping, i + 1
            if s[i] == ",":
                i += 1
                continue
            key, nxt = _flow(s, i)
            if nxt == i:
                raise YamlError("bad flow mapping")
            i = _skip_ws(s, nxt)
            value: Any = None
            if i < len(s) and s[i] == ":":
                value, i = _flow(s, i + 1)
            mapping["" if key is None else str(key)] = value
    if c in ("'", '"'):
        return _quoted(s, i)
    j = i
    while j < len(s):
        if s.startswith("${{", j):
            end = s.find("}}", j)
            j = len(s) if end < 0 else end + 2
            continue
        if s[j] in ",]}":
            break
        if s[j] == ":" and (j + 1 == len(s) or s[j + 1] in " \t,]}"):
            break
        j += 1
    text = s[i:j].strip()
    return (None if text in ("", "~", "null") else text), j


def _scalar(text: str) -> Any:
    t = text.strip()
    if t == "" or t in ("~", "null"):
        return None
    if t[0] in "[{":
        value, end = _flow(t, 0)
        if t[end:].strip():
            raise YamlError(f"unexpected text after flow value: {t[end:].strip()!r}")
        return value
    if t[0] in "'\"":
        value, end = _quoted(t, 0)
        if t[end:].strip():
            raise YamlError(f"unexpected text after quoted value: {t[end:].strip()!r}")
        return value
    return t


def _key(text: str) -> str:
    if text and text[0] in "'\"":
        return _quoted(text, 0)[0]
    return text


class _Parser:
    def __init__(self, text: str) -> None:
        self.raw = text.splitlines()
        self.pos = 0

    def _indent(self, i: int) -> int:
        line = self.raw[i]
        return len(line) - len(line.lstrip(" "))

    def _content(self, i: int) -> str:
        return _strip_comment(self.raw[i]).strip()

    def _skip(self) -> bool:
        """Move to the next content line; False at end of input."""
        while self.pos < len(self.raw):
            if self._content(self.pos) not in ("", "---", "..."):
                return True
            self.pos += 1
        return False

    def _err(self, msg: str) -> YamlError:
        return YamlError(f"line {self.pos + 1}: {msg}")

    def parse(self) -> Any:
        if not self._skip():
            return None
        return self._block(self._indent(self.pos))

    def _block(self, indent: int) -> Any:
        content = self._content(self.pos)
        if content == "-" or content.startswith("- "):
            return self._seq(indent)
        if _find_colon(content) >= 0:
            return self._map(indent)
        self.pos += 1
        return self._scalar_lines(content, indent - 1)

    def _map(self, indent: int) -> LMap:
        out = LMap()
        while self._skip():
            ind = self._indent(self.pos)
            if ind < indent:
                break
            if ind > indent:
                raise self._err("unexpected indentation")
            content = self._content(self.pos)
            if content == "-" or content.startswith("- "):
                break
            colon = _find_colon(content)
            if colon < 0:
                raise self._err(f"expected 'key: value', got {content!r}")
            key = _key(content[:colon].strip())
            lineno = self.pos + 1
            self.pos += 1
            out[key] = self._value(content[colon + 1:].strip(), indent)
            out.lines[key] = lineno
        return out

    def _seq(self, indent: int) -> LSeq:
        out = LSeq()
        while self._skip():
            ind = self._indent(self.pos)
            if ind < indent:
                break
            if ind > indent:
                raise self._err("unexpected indentation")
            content = self._content(self.pos)
            if not (content == "-" or content.startswith("- ")):
                break
            out.lines.append(self.pos + 1)
            after = content[1:].lstrip()
            offset = ind + len(content) - len(after)
            if after == "":
                self.pos += 1
                if self._skip() and self._indent(self.pos) > indent:
                    out.append(self._block(self._indent(self.pos)))
                else:
                    out.append(None)
            elif after.startswith("- ") or _find_colon(after) >= 0:
                # Re-seat the item body as an indented line and parse it as a block.
                self.raw[self.pos] = " " * offset + after
                out.append(self._block(offset))
            else:
                self.pos += 1
                out.append(self._value(after, indent))
        return out

    def _value(self, rest: str, indent: int) -> Any:
        """Value after 'key:' (pos is already on the following line)."""
        if rest == "":
            if not self._skip():
                return None
            ni = self._indent(self.pos)
            content = self._content(self.pos)
            if ni > indent:
                return self._block(ni)
            if ni == indent and (content == "-" or content.startswith("- ")):
                return self._seq(indent)
            return None
        if rest[0] in "|>":
            return self._block_scalar(rest, indent)
        return self._scalar_lines(rest, indent)

    def _scalar_lines(self, text: str, indent: int) -> Any:
        """Scalar or flow value, joining continuation lines indented deeper."""
        while self._skip() and (
            _flow_open(text) or self._indent(self.pos) > indent
        ):
            if not _flow_open(text) and text[:1] in "[{":
                break
            text += " " + self._content(self.pos)
            self.pos += 1
        return _scalar(text)

    def _block_scalar(self, header: str, indent: int) -> str:
        style = header[0]
        chomp = "-" if "-" in header else "+" if "+" in header else ""
        lines: list[str] = []
        block_indent: int | None = None
        while self.pos < len(self.raw):
            line = self.raw[self.pos]
            if line.strip() == "":
                lines.append("")
                self.pos += 1
                continue
            ind = self._indent(self.pos)
            if block_indent is None:
                if ind <= indent:
                    break
                block_indent = ind
            if ind < block_indent:
                break
            lines.append(line[block_indent:])
            self.pos += 1
        trailing = 0
        while lines and lines[-1] == "":
            lines.pop()
            trailing += 1
        if style == "|":
            text = "\n".join(lines)
        else:
            parts: list[str] = []
            for ln in lines:
                if ln == "":
                    parts.append("\n")
                else:
                    if parts and not parts[-1].endswith("\n"):
                        parts.append(" ")
                    parts.append(ln)
            text = "".join(parts)
        if not lines:
            return ""
        if chomp == "-":
            return text
        if chomp == "+":
            return text + "\n" * (1 + trailing)
        return text + "\n"


def parse_yaml(text: str) -> Any:
    """Parse the supported YAML subset. Mappings are LMap, sequences LSeq."""
    return _Parser(text).parse()


# ---------------------------------------------------------------------------
# Workflow model
# ---------------------------------------------------------------------------

@dataclass
class Step:
    name: str | None = None
    id: str | None = None
    uses: str | None = None
    with_map: dict[str, Any] = field(default_factory=dict)
    run_text: str | None = None
    env: dict[str, Any] = field(default_factory=dict)
    if_cond: str | None = None
    line: int = 0


@dataclass
class Job:
    id: str
    name: str | None = None
    permissions: dict[str, Any] | str | None = None
    environment: str | None = None
    if_cond: str | None = None
    env: dict[str, Any] = field(default_factory=dict)
    needs: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    line: int = 0


@dataclass
class Workflow:
    path: Path
    name: str  # declared name, else the file name (GitHub shows the path)
    triggers: set[str] = field(default_factory=set)
    workflow_run_names: list[str] = field(default_factory=list)
    workflow_run_types: list[str] = field(default_factory=list)
    top_permissions: dict[str, Any] | str | None = None
    top_env: dict[str, Any] = field(default_factory=dict)
    jobs: list[Job] = field(default_factory=list)
    lines: list[str] = field(default_factory=list)  # raw text, index = line - 1


def _opt_str(v: Any) -> str | None:
    return None if v is None else str(v)


def _str_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v if x is not None]
    return [str(v)]


def _map_of(v: Any) -> dict[str, Any]:
    return {str(k): x for k, x in v.items()} if isinstance(v, dict) else {}


def _build_step(raw: Any, line: int) -> Step:
    d = raw if isinstance(raw, dict) else {}
    return Step(
        name=_opt_str(d.get("name")),
        id=_opt_str(d.get("id")),
        uses=_opt_str(d.get("uses")),
        with_map=_map_of(d.get("with")),
        run_text=_opt_str(d.get("run")),
        env=_map_of(d.get("env")),
        if_cond=_opt_str(d.get("if")),
        line=line,
    )


def _build_job(job_id: str, raw: Any, line: int) -> Job:
    d = raw if isinstance(raw, dict) else {}
    env_block = d.get("environment")
    if isinstance(env_block, dict):
        env_block = env_block.get("name")
    steps_raw = d.get("steps")
    steps: list[Step] = []
    if isinstance(steps_raw, list):
        item_lines = getattr(steps_raw, "lines", [])
        for i, item in enumerate(steps_raw):
            steps.append(_build_step(item, item_lines[i] if i < len(item_lines) else 0))
    perms = d.get("permissions")
    return Job(
        id=job_id,
        name=_opt_str(d.get("name")),
        permissions=perms if isinstance(perms, (dict, str)) else None,
        environment=_opt_str(env_block),
        if_cond=_opt_str(d.get("if")),
        env=_map_of(d.get("env")),
        needs=_str_list(d.get("needs")),
        steps=steps,
        line=line,
    )


def _on_block(data: dict[str, Any]) -> Any:
    for key in ("on", True):  # YAML 1.1 loaders turn the bare key on into True
        if key in data:
            return data[key]
    return None


def parse_workflow(path: str | Path) -> Workflow:
    """Read and model one workflow file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    try:
        data = parse_yaml(text)
    except YamlError as exc:
        raise YamlError(f"{p}: {exc}") from exc
    if not isinstance(data, dict):
        data = LMap()

    on = _on_block(data)
    triggers: set[str] = set()
    run_names: list[str] = []
    run_types: list[str] = []
    if isinstance(on, str):
        triggers.add(on)
    elif isinstance(on, list):
        triggers.update(str(x) for x in on)
    elif isinstance(on, dict):
        triggers.update(str(k) for k in on)
        wr = on.get("workflow_run")
        if isinstance(wr, dict):
            run_names = _str_list(wr.get("workflows"))
            run_types = _str_list(wr.get("types"))

    jobs: list[Job] = []
    jobs_raw = data.get("jobs")
    if isinstance(jobs_raw, dict):
        job_lines = getattr(jobs_raw, "lines", {})
        for job_id, body in jobs_raw.items():
            jobs.append(_build_job(str(job_id), body, job_lines.get(job_id, 0)))

    perms = data.get("permissions")
    return Workflow(
        path=p,
        name=_opt_str(data.get("name")) or p.name,
        triggers=triggers,
        workflow_run_names=run_names,
        workflow_run_types=run_types,
        top_permissions=perms if isinstance(perms, (dict, str)) else None,
        top_env=_map_of(data.get("env")),
        jobs=jobs,
        lines=text.splitlines(),
    )


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

_SKIP_DIRS = {".git", "node_modules"}


def _yaml_files(directory: Path) -> list[Path]:
    return sorted(
        p for p in directory.iterdir()
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )


def discover_workflows(path: str | Path) -> list[Path]:
    """Workflow files for a file, a repo root, a workflows dir or a tree of repos."""
    p = Path(path)
    if p.is_file():
        return [p]
    if not p.is_dir():
        raise FileNotFoundError(str(path))
    wf_dir = p / ".github" / "workflows"
    if wf_dir.is_dir():
        return _yaml_files(wf_dir)
    direct = _yaml_files(p)
    if direct:
        return direct
    found: list[Path] = []
    for root, dirs, _files in os.walk(p):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        here = Path(root)
        if here.name == "workflows" and here.parent.name == ".github":
            found.extend(_yaml_files(here))
            dirs[:] = []
    return found


def load_workflows(path: str | Path) -> list[Workflow]:
    return [parse_workflow(p) for p in discover_workflows(path)]


# ---------------------------------------------------------------------------
# Helper predicates
# ---------------------------------------------------------------------------

_UPLOAD_RE = re.compile(r"^actions/upload-artifact(?:/|@|$)", re.I)
_DOWNLOAD_RE = re.compile(r"^actions/download-artifact(?:/|@|$)", re.I)
_CHECKOUT_RE = re.compile(r"^actions/checkout(?:/|@|$)", re.I)
_SECRET_RE = re.compile(
    r"\bsecrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\[\s*(['\"])([^'\"]+)\2\s*\])",
    re.I,
)


def is_upload(step: Step) -> bool:
    return bool(step.uses and _UPLOAD_RE.match(step.uses.strip()))


def is_download(step: Step) -> bool:
    return bool(step.uses and _DOWNLOAD_RE.match(step.uses.strip()))


def artifact_name(step: Step) -> str:
    """Artifact name of an upload or download step; "artifact" when unset.

    Note a download with no name fetches every artifact of the run, so rules
    should treat that default as a wildcard.
    """
    name = step.with_map.get("name")
    return str(name).strip() if name not in (None, "") else "artifact"


def secret_names_in(text: str | None) -> list[str]:
    """Secret names referenced as secrets.NAME or secrets['NAME'], in order."""
    seen: list[str] = []
    for m in _SECRET_RE.finditer(text or ""):
        name = m.group(1) or m.group(3)
        if name not in seen:
            seen.append(name)
    return seen


def _strings(obj: Any) -> Iterator[str]:
    if obj is None:
        return
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)
    else:
        yield str(obj)


def job_secret_names(job: Job, workflow: Workflow, include_github_token: bool = False) -> list[str]:
    """Secrets a job can read: workflow env, job env and every step field."""
    texts: list[str] = [*_strings(workflow.top_env), *_strings(job.env), *_strings(job.if_cond)]
    for step in job.steps:
        texts += [*_strings(step.with_map), *_strings(step.env),
                  *_strings(step.run_text), *_strings(step.if_cond)]
    names: list[str] = []
    for text in texts:
        for name in secret_names_in(text):
            if name not in names and (include_github_token or name.upper() != "GITHUB_TOKEN"):
                names.append(name)
    return names


def effective_permissions(job: Job, workflow: Workflow) -> dict[str, Any] | str | None:
    """Job permissions override the workflow's wholesale; None means unset."""
    return job.permissions if job.permissions is not None else workflow.top_permissions


def job_write_permissions(job: Job, workflow: Workflow) -> list[str]:
    """Scopes with write access ("write-all" for the blanket form).

    read-all and {} give none. When nothing is declared the token falls back
    to the repository default, which a file cannot tell; that returns [] and
    callers can check effective_permissions(...) is None.
    """
    perm = effective_permissions(job, workflow)
    if perm is None:
        return []
    if isinstance(perm, str):
        return ["write-all"] if perm.strip() == "write-all" else []
    return [str(k) for k, v in perm.items() if str(v).strip() == "write"]


def checkout_ref_repo(step: Step) -> tuple[str | None, str | None] | None:
    """(repository, ref) of an actions/checkout step, None for any other step."""
    if not (step.uses and _CHECKOUT_RE.match(step.uses.strip())):
        return None
    return _opt_str(step.with_map.get("repository")), _opt_str(step.with_map.get("ref"))


# --- rules and CLI below (next chunk) ---


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    severity: str
    rule: str
    file: str
    job: str
    line: int
    message: str
    chain: str = ""


_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_HEAD_RE = re.compile(r"workflow_run\.head_(?:sha|ref|branch|repository)")
_CMD = r"(?:^|[;&|(]|\$\()\s*(?:sudo\s+)?"
_EXEC_RE = re.compile(
    _CMD + r"(?:(?:npm|npx|pnpm|yarn|bun|make|bash|sh|pytest|cargo|mvn|gradle)\b"
    r"|pip3?\s+install\b|python3?\s+-m\s+pip\s+install\b|go\s+(?:test|build)\b|\./\S)",
    re.M,
)
_READ_RE = re.compile(r"\b(?:cat|jq|head|tail|readFile\w*|fromJSON|source)\b|<\s*[^<\s]")
_VALID_RE = re.compile(r"\^\[?(?:0-9|\\d)\]?[+*]?\$|=~\s*\^")
_OUT_RE = re.compile(r"""["']?([A-Za-z_][\w-]*)(?:<<|=)""")
_TOKEN_SPLIT = re.compile(r"""[\s"'()$<>=;|`]+""")


def _norm_path(p: str) -> str:
    p = p.strip().strip("\"'")
    while p.startswith("./"):
        p = p[2:]
    return p.rstrip("/") or "."


def _under(token: str, path: str) -> bool:
    t = _norm_path(token)
    if path == ".":
        return not t.startswith(("/", "-", ".")) or token.startswith("./")
    return t == path or t.startswith(path + "/")


def _reads_download(text: str, paths: list[str]) -> bool:
    for line in text.splitlines():
        if not _READ_RE.search(line):
            continue
        toks = [t for t in _TOKEN_SPLIT.split(line) if t]
        if any(i and any(_under(t, p) for p in paths) for i, t in enumerate(toks)):
            return True
    return False


def _writes(text: str, sink: str) -> list[str]:
    """Names written to GITHUB_OUTPUT / GITHUB_ENV in a run script."""
    names: list[str] = []
    for line in text.splitlines():
        if sink in line:
            m = _OUT_RE.search(line.split(">>")[0].split("tee")[0])
            if m and m.group(1) not in names:
                names.append(m.group(1))
    return names


def _refs(text: str | None, tainted: set[str]) -> bool:
    for expr in _EXPR_RE.findall(text or ""):
        flat = re.sub(r"\s+", "", expr)
        if any(re.search(re.escape(t) + r"(?![\w-])", flat) for t in tainted):
            return True
    return False


def _line_of(wf: Workflow, needle: str) -> int:
    for i, ln in enumerate(wf.lines, 1):
        if needle in ln:
            return i
    return 1


def _uploads(wf: Workflow) -> set[str]:
    return {artifact_name(s) for j in wf.jobs for s in j.steps if is_upload(s)}


def _resolve(name: str, wfs: list[Workflow]) -> Workflow | None:
    n = name.strip().lower()
    for w in wfs:
        if n in (w.name.lower(), w.path.stem.lower(), w.path.name.lower()):
            return w
    return None


def _named(step: Step) -> bool:
    return any(step.with_map.get(k) not in (None, "") for k in ("name", "pattern", "artifact-ids"))


def _analyze_job(wf: Workflow, job: Job, producers: list[Workflow], chain: str) -> list[Finding]:
    out: list[Finding] = []
    secrets = job_secret_names(job, wf)
    writes = job_write_permissions(job, wf)
    privileged = bool(secrets or writes)

    def add(sev: str, rule: str, line: int, msg: str) -> None:
        out.append(Finding(sev, rule, str(wf.path), job.id, line, msg, chain))

    unsafe = any(str(s.with_map.get("allow-unsafe-pr-checkout")).strip().lower() == "true"
                 for s in job.steps)
    paths: list[str] = []
    tainted: set[str] = set()
    downloaded = tainted_checkout = False
    for step in job.steps:
        for k, v in step.env.items():
            if _refs(str(v), tainted):
                tainted.add(f"env.{k}")
        if is_download(step):
            downloaded = True
            paths.append(_norm_path(str(step.with_map.get("path") or ".")))
            if not _named(step):
                add("HIGH" if privileged else "MEDIUM", "DOWNLOAD-ALL", step.line,
                    "download-artifact fetches every artifact of the triggering run; name the one you need")
            elif step.with_map.get("name") and producers:
                name = artifact_name(step)
                if "${{" not in name and not any(name in _uploads(p) for p in producers):
                    add("MEDIUM", "ARTIFACT-MISMATCH", step.line,
                        f"artifact {name!r} is never uploaded by {', '.join(p.name for p in producers)}")
        ck = checkout_ref_repo(step)
        if ck is not None:
            ref_txt = " ".join(x or "" for x in ck)
            if _refs(ref_txt, tainted) or _HEAD_RE.search(ref_txt):
                tainted_checkout = True
                crit = bool(secrets or writes or job.environment or unsafe)
                add("CRITICAL" if crit else "HIGH", "ARTIFACT-CHECKOUT", step.line,
                    "checkout ref/repository is controlled by the triggering run or an artifact value")
        if step.run_text is None:
            continue
        text = step.run_text
        if _refs(text, tainted):
            add("CRITICAL" if secrets else "HIGH", "ARTIFACT-SHELL", step.line,
                "artifact-derived value interpolated into a shell script; pass it through env instead")
        if (downloaded or tainted_checkout) and privileged and _EXEC_RE.search(text):
            add("CRITICAL" if secrets else "HIGH", "ARTIFACT-EXEC", step.line,
                "build/install/test command runs after downloading artifacts or checking out untrusted code "
                + ("with secrets" if secrets else "with write permissions"))
        if paths and _reads_download(text, paths) and not _VALID_RE.search(text):
            if step.id:
                tainted.update(f"steps.{step.id}.outputs.{n}" for n in _writes(text, "GITHUB_OUTPUT"))
            tainted.update(f"env.{n}" for n in _writes(text, "GITHUB_ENV"))
    guard = job.if_cond or ""
    guarded = "head_repository" in guard and "github.repository" in guard and "==" in guard
    if (out and not guarded and not job.environment
            and any("pull_request" in p.triggers for p in producers)):
        out.append(Finding("LOW", "UNGUARDED-CHAIN", str(wf.path), job.id, job.line,
                           "producer runs on pull_request and this job has no same-repo guard "
                           "(head_repository == github.repository)", chain))
    if guarded:
        for f in out:
            if f.severity in ("CRITICAL", "HIGH"):
                f.severity = "LOW"
                f.message += " (guarded to same-repo runs)"
    return out


def analyze(workflows: list[Workflow]) -> tuple[list[Finding], list[dict[str, Any]]]:
    findings: list[Finding] = []
    chains: list[dict[str, Any]] = []
    for wf in workflows:
        if "workflow_run" not in wf.triggers and not wf.workflow_run_names:
            continue
        producers: list[Workflow] = []
        for n in wf.workflow_run_names:
            p = _resolve(n, workflows)
            if p is None:
                findings.append(Finding("MEDIUM", "UNMATCHED-PRODUCER", str(wf.path), "",
                                        _line_of(wf, n), f"workflow_run names {n!r}, which matches no workflow in scope"))
            elif p not in producers:
                producers.append(p)
        dl_jobs = [j for j in wf.jobs if any(is_download(s) for s in j.steps)]
        dl_steps = [s for j in dl_jobs for s in j.steps if is_download(s)]
        wild = any(not _named(s) for s in dl_steps)
        wanted = {artifact_name(s) for s in dl_steps if s.with_map.get("name")}
        labels = []
        for p in producers:
            up = _uploads(p)
            chains.append({"producer": p.name, "consumer": wf.name,
                           "artifacts": sorted(up if wild else wanted & up),
                           "jobs": [j.id for j in dl_jobs]})
            labels.append(f"{p.name} -> {wf.name}")
        for job in wf.jobs:
            findings += _analyze_job(wf, job, producers, "; ".join(labels))
    findings.sort(key=lambda f: (_SEV_RANK[f.severity], f.file, f.line))
    return findings, chains


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

__version__ = "0.1.0"


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in _SEV_RANK}
    for f in findings:
        counts[f.severity] += 1
    return counts


def _verdict(counts: dict[str, int]) -> str:
    if counts["CRITICAL"] or counts["HIGH"]:
        return "EXPOSED"
    if counts["MEDIUM"] or counts["LOW"]:
        return "REVIEW"
    return "CLEAN"


def _finding_line(f: Finding) -> str:
    where = f"{f.file} job {f.job} line {f.line}" if f.job else f"{f.file} line {f.line}"
    return f"{f.severity} [{f.rule}] {where}: {f.message}"


def _chain_line(c: dict[str, Any]) -> str:
    arts = ", ".join(c["artifacts"]) or "none"
    return f"chain: {c['producer']} -> artifact({arts}) -> {c['consumer']}"


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="runchain",
        description="Find workflow_run chains that carry untrusted artifact data "
                    "into a secret-bearing job.",
    )
    ap.add_argument("path", nargs="?", default=".",
                    help="workflow file, repo root, workflows dir or tree of repos (default: .)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--quiet", action="store_true", help="print findings and verdict only")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 on MEDIUM findings too")
    ap.add_argument("--version", action="version", version=f"runchain {__version__}")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        workflows = load_workflows(args.path)
    except (OSError, YamlError) as exc:
        print(f"runchain: error: {exc}", file=sys.stderr)
        return 2
    if not workflows:
        print(f"runchain: no workflow files found under {args.path}", file=sys.stderr)
        return 2

    findings, chains = analyze(workflows)
    findings.sort(key=lambda f: (_SEV_RANK[f.severity], f.file, f.line))
    counts = _counts(findings)
    verdict = _verdict(counts)

    if args.json:
        print(json.dumps({
            "workflows": len(workflows),
            "chains": chains,
            "findings": [asdict(f) for f in findings],
            "verdict": verdict,
            "counts": counts,
        }, indent=2))
    else:
        if not args.quiet:
            print(f"runchain: {len(workflows)} workflow(s), {len(chains)} chain(s)")
            for c in chains:
                print(_chain_line(c))
        for f in findings:
            print(_finding_line(f))
        if verdict == "CLEAN":
            print("VERDICT: CLEAN")
        else:
            tally = ", ".join(f"{counts[s]} {s}" for s in _SEV_RANK)
            print(f"VERDICT: {verdict} ({tally})")

    failing = counts["CRITICAL"] + counts["HIGH"] + (counts["MEDIUM"] if args.strict else 0)
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
