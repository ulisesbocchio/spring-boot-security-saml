#!/usr/bin/env python3
"""Verify documentation links, strict GitHub heading anchors, configuration-property parity, and extension-point classes."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
REF_DEF_RE = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*(\S+)")

METADATA_PATH = (
    ROOT
    / "spring-boot-security-saml"
    / "target"
    / "classes"
    / "META-INF"
    / "spring-configuration-metadata.json"
)
CONFIG_REF_DOC = ROOT / "docs" / "reference" / "configuration-properties.md"
EXTENSION_REF_DOC = ROOT / "docs" / "reference" / "extension-points-and-beans.md"


def github_slug(heading_text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading_text.strip())
    text = text.replace("`", "").lower()
    cleaned = "".join(ch for ch in text if ch.isalnum() or ch in (" ", "-", "_"))
    return cleaned.replace(" ", "-")


def split_fenced_blocks(text: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (non_fenced_lines, list of (info_string, code_body)) supporting ``` and ~~~ fences."""
    non_fenced: list[str] = []
    code_blocks: list[tuple[str, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    block_info = ""
    block_lines: list[str] = []

    for line in text.splitlines():
        if not in_fence:
            m = FENCE_OPEN_RE.match(line)
            if m:
                marker = m.group(1)
                info = m.group(2).strip()
                if marker[0] == "`" and "`" in info:
                    non_fenced.append(line)
                    continue
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                block_info = info
                block_lines = []
                continue
            non_fenced.append(line)
        else:
            stripped = line.lstrip(" ")
            if (
                len(line) - len(stripped) <= 3
                and len(stripped) >= fence_len
                and set(stripped.rstrip()) == {fence_char}
            ):
                code_blocks.append((block_info, "\n".join(block_lines)))
                in_fence = False
                continue
            block_lines.append(line)

    if in_fence:
        code_blocks.append((block_info, "\n".join(block_lines)))
    return non_fenced, code_blocks


def strip_inline_code(line: str) -> str:
    """Remove CommonMark inline code spans (`...`, ``...``) while preserving outer text."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] == "`":
            j = i
            while j < n and line[j] == "`":
                j += 1
            ticks = line[i:j]
            end = line.find(ticks, j)
            if end != -1:
                out.append("CODE")
                i = end + len(ticks)
                continue
        out.append(line[i])
        i += 1
    return "".join(out)


def extract_link_destination(raw: str) -> str:
    """Strip optional angle brackets and link titles from a Markdown destination."""
    s = raw.strip()
    if s.startswith("<") and ">" in s:
        return s[1 : s.index(">")].strip()
    return s.split()[0] if s else ""


def collect_anchors(md_path: pathlib.Path) -> set[str]:
    anchors: set[str] = set()
    assigned_headings: set[str] = set()
    non_fenced, _ = split_fenced_blocks(md_path.read_text(encoding="utf-8"))
    for line in non_fenced:
        for m in re.finditer(r'id="([^"]+)"', line):
            anchors.add(m.group(1))
        m = re.match(r"^#{1,6}\s+(.+)$", line)
        if m:
            raw_heading = re.sub(r"\s+#+\s*$", "", m.group(1).strip())
            base = github_slug(raw_heading)
            candidate = base
            suffix = 1
            while candidate in assigned_headings:
                candidate = f"{base}-{suffix}"
                suffix += 1
            assigned_headings.add(candidate)
            anchors.add(candidate)
    return anchors


def check_markdown_links() -> list[str]:
    cache: dict[pathlib.Path, set[str]] = {}

    def anchors_for(path: pathlib.Path) -> set[str]:
        if path not in cache:
            cache[path] = collect_anchors(path)
        return cache[path]

    errors: list[str] = []
    checked = 0
    for md in sorted(ROOT.rglob("*.md")):
        if any(part in (".git", "target", ".mvn", "node_modules") for part in md.parts):
            continue
        non_fenced, _ = split_fenced_blocks(md.read_text(encoding="utf-8"))
        destinations: list[str] = []

        for line in non_fenced:
            ref_match = REF_DEF_RE.match(line)
            if ref_match:
                destinations.append(extract_link_destination(ref_match.group(2)))
                continue
            cleaned = strip_inline_code(line)
            for m in re.finditer(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", cleaned):
                # Skip '[' only when preceded by an odd number of backslashes (e.g. '\[', not '\\[')
                pos = m.start()
                slashes = 0
                while pos - 1 - slashes >= 0 and cleaned[pos - 1 - slashes] == "\\":
                    slashes += 1
                if slashes % 2 == 1:
                    continue
                destinations.append(extract_link_destination(m.group(1)))

        for url in destinations:
            if not url or url.startswith(("http://", "https://", "mailto:")):
                continue
            checked += 1
            path_part, _, frag = url.partition("#")
            target = (md.parent / path_part).resolve() if path_part else md.resolve()
            if not target.exists():
                errors.append(f"{md.relative_to(ROOT)}: broken file link -> {url}")
            elif frag and target.suffix == ".md" and frag not in anchors_for(target):
                errors.append(f"{md.relative_to(ROOT)}: broken anchor -> {url}")
    print(f"Checked {checked} relative Markdown links & anchors.")
    return errors


def check_configuration_metadata_parity() -> list[str]:
    errors: list[str] = []
    if not METADATA_PATH.exists():
        errors.append(
            f"Missing {METADATA_PATH.relative_to(ROOT)} — run 'mvn -B -ntp compile' before scripts/verify-docs.py"
        )
        return errors
    if not CONFIG_REF_DOC.exists():
        errors.append(f"Missing {CONFIG_REF_DOC.relative_to(ROOT)}")
        return errors

    metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    generated_props = {
        p["name"] for p in metadata.get("properties", []) if p["name"].startswith("saml.sso.")
    }
    group_prefixes = {
        g["name"] for g in metadata.get("groups", []) if g["name"].startswith("saml.sso")
    }

    non_fenced, _ = split_fenced_blocks(CONFIG_REF_DOC.read_text(encoding="utf-8"))
    documented_table_props: set[str] = set()
    for line in non_fenced:
        if not line.lstrip().startswith("|"):
            continue
        first_cell = line.split("|")[1].strip() if len(line.split("|")) > 2 else ""
        m = re.match(r"^`(saml\.sso\.[a-z0-9.-]+)`$", first_cell)
        if m:
            prop = m.group(1)
            if prop not in group_prefixes:
                documented_table_props.add(prop)

    missing_from_docs = sorted(generated_props - documented_table_props)
    extra_in_docs = sorted(documented_table_props - generated_props)

    for prop in missing_from_docs:
        errors.append(
            f"{CONFIG_REF_DOC.relative_to(ROOT)}: missing generated property '{prop}'"
        )
    for prop in extra_in_docs:
        errors.append(
            f"{CONFIG_REF_DOC.relative_to(ROOT)}: documented property '{prop}' not found in spring-configuration-metadata.json"
        )

    print(
        f"Checked {len(generated_props)} generated saml.sso.* properties against {CONFIG_REF_DOC.relative_to(ROOT)}."
    )
    return errors


def check_extension_point_classes() -> list[str]:
    errors: list[str] = []
    if not EXTENSION_REF_DOC.exists():
        errors.append(f"Missing {EXTENSION_REF_DOC.relative_to(ROOT)}")
        return errors

    existing_fqns: set[str] = set()
    for java_file in ROOT.rglob("src/main/java/**/*.java"):
        rel = java_file.as_posix().split("src/main/java/", 1)[1]
        fqn = rel[:-5].replace("/", ".")
        existing_fqns.add(fqn)

    non_fenced, _ = split_fenced_blocks(EXTENSION_REF_DOC.read_text(encoding="utf-8"))
    checked = 0
    for line in non_fenced:
        for m in re.finditer(
            r"`(com\.github\.ulisesbocchio\.spring\.boot\.security\.saml\.[A-Za-z0-9_.]+)`",
            line,
        ):
            fqn = m.group(1)
            checked += 1
            if fqn not in existing_fqns:
                errors.append(
                    f"{EXTENSION_REF_DOC.relative_to(ROOT)}: referenced class '{fqn}' does not exist in src/main/java"
                )
    print(f"Checked {checked} fully-qualified class references in {EXTENSION_REF_DOC.relative_to(ROOT)}.")
    return errors


def check_doc_versions() -> list[str]:
    sync_script = ROOT / "scripts" / "sync-doc-versions.py"
    if not sync_script.is_file():
        return [f"Missing {sync_script.relative_to(ROOT)}"]
    result = subprocess.run(
        [sys.executable, str(sync_script), "--check"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.returncode != 0:
        details = [line.strip().lstrip("- ") for line in result.stderr.splitlines() if line.strip()]
        return details or ["sync-doc-versions.py --check failed"]
    return []


def main() -> int:
    errors = (
        check_markdown_links()
        + check_configuration_metadata_parity()
        + check_extension_point_classes()
        + check_doc_versions()
    )
    if errors:
        print("Documentation verification FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("Documentation verification PASSED (0 errors).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
