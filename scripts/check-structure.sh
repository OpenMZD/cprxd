#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Clean-room structural complexity & monotonic ratchet gate for cprxd.
# Enforces hard LOC ceilings for new Rust modules and prevents grandfathered monoliths or
# Clippy structural allow suppressions from growing (shrinks monotonically to zero debt).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
BASELINE="${CPRXD_STRUCTURE_BASELINE:-$ROOT_DIR/scripts/structure-baseline.json}"
MODE="check"

case "${1:-}" in
    "") ;;
    --print-baseline)
        MODE="print-baseline"
        ;;
    -h|--help)
        cat >&2 <<'EOF'
Usage: scripts/check-structure.sh [--print-baseline]

Enforces structural complexity caps and monotonic ratchet ceilings across crates/:
  - New non-test .rs files: prod_loc <= 500, inline #[cfg(test)] <= 250
  - New sibling test files (tests.rs / tests/*.rs): test_loc <= 800
  - Zero crate-wide #![allow(clippy::<structural>)] suppressions
  - Zero new #[allow(clippy::<structural>)] suppressions beyond scripts/structure-baseline.json
  - Zero growth (+0 LOC) in grandfathered monoliths listed in scripts/structure-baseline.json
EOF
        exit 0
        ;;
    *)
        echo "ERROR: unknown argument: $1" >&2
        exit 2
        ;;
esac

command -v python3 >/dev/null 2>&1 || {
    echo "ERROR: python3 is required for scripts/check-structure.sh" >&2
    exit 1
}

python3 - "$ROOT_DIR" "$BASELINE" "$MODE" <<'PY'
import collections
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
baseline_path = pathlib.Path(sys.argv[2])
mode = sys.argv[3]

HARD_MAX_PROD_LOC = 500
HARD_MAX_INLINE_TEST_LOC = 250
HARD_MAX_TEST_FILE_LOC = 800

TRACKED_CLIPPY_ALLOWS = (
    "cognitive_complexity",
    "expect_used",
    "fn_params_excessive_bools",
    "large_enum_variant",
    "struct_excessive_bools",
    "too_many_arguments",
    "too_many_lines",
    "undocumented_unsafe_blocks",
    "unwrap_used",
)
TRACKED_SET = set(TRACKED_CLIPPY_ALLOWS)
FORBIDDEN_BROAD_ALLOWS = frozenset(
    {
        "warnings",
        "clippy::all",
        "clippy::pedantic",
        "clippy::restriction",
        "clippy::complexity",
        "clippy::perf",
        "clippy::nursery",
    }
)

CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
ALLOW_CALL_RE = re.compile(r"(?<![A-Za-z0-9_])(?:allow|expect)\s*\(")
IDENT_PATH_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*")


def iter_attributes(stripped_code: str):
    """Yield (is_inner, attr_body) for every #[...] and #![...] attribute using balanced brackets."""
    n = len(stripped_code)
    i = 0
    while i < n:
        if stripped_code[i] != "#":
            i += 1
            continue
        j = i + 1
        while j < n and stripped_code[j].isspace():
            j += 1
        is_inner = False
        if j < n and stripped_code[j] == "!":
            is_inner = True
            j += 1
            while j < n and stripped_code[j].isspace():
                j += 1
        if j >= n or stripped_code[j] != "[":
            i += 1
            continue
        body_start = j + 1
        depth = 1
        k = body_start
        while k < n and depth > 0:
            ch = stripped_code[k]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            k += 1
        if depth == 0:
            yield is_inner, stripped_code[body_start : k - 1]
            i = k
        else:
            i += 1


def iter_allow_expect_lints(attr_body: str):
    """Yield normalized lint paths from every balanced allow(...)/expect(...) call inside attr_body."""
    n = len(attr_body)
    pos = 0
    while True:
        m = ALLOW_CALL_RE.search(attr_body, pos)
        if not m:
            break
        start = m.end()
        depth = 1
        k = start
        while k < n and depth > 0:
            ch = attr_body[k]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            k += 1
        if depth != 0:
            break
        inner = attr_body[start : k - 1]
        for raw_entry in inner.split(","):
            entry = raw_entry.strip()
            if not entry or "=" in entry:
                continue
            m_path = IDENT_PATH_RE.fullmatch(entry)
            if m_path:
                yield re.sub(r"\s*::\s*", "::", entry)
        pos = k


def strip_comments_and_strings(raw_text: str):
    """Return per-line code strings with comments, strings, raw strings, and char literals stripped."""
    n = len(raw_text)
    i = 0
    line_idx = 0
    lines = [[] for _ in range(raw_text.count("\n") + 2)]
    while i < n:
        ch = raw_text[i]
        if ch == "\n":
            line_idx += 1
            i += 1
            continue
        if raw_text[i : i + 2] == "//":
            while i < n and raw_text[i] != "\n":
                i += 1
            continue
        if raw_text[i : i + 2] == "/*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if raw_text[i] == "\n":
                    line_idx += 1
                    i += 1
                elif raw_text[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif raw_text[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        # Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        if ch in ("r", "b", "c") and (i == 0 or not (raw_text[i - 1].isalnum() or raw_text[i - 1] == "_")):
            m_raw = re.match(r'(?:b|c)?r(#*)"', raw_text[i : i + 64])
            if m_raw:
                end_pat = '"' + m_raw.group(1)
                i += len(m_raw.group(0))
                while i < n:
                    if raw_text[i] == "\n":
                        line_idx += 1
                        i += 1
                    elif raw_text.startswith(end_pat, i):
                        i += len(end_pat)
                        break
                    else:
                        i += 1
                continue
        # Standard, byte, or C strings
        if ch == '"' or (
            ch in ("b", "c")
            and i + 1 < n
            and raw_text[i + 1] == '"'
            and (i == 0 or not (raw_text[i - 1].isalnum() or raw_text[i - 1] == "_"))
        ):
            i += 2 if ch != '"' else 1
            while i < n:
                if raw_text[i] == "\\":
                    if i + 1 < n and raw_text[i + 1] == "\n":
                        line_idx += 1
                    i += 2
                elif raw_text[i] == "\n":
                    line_idx += 1
                    i += 1
                elif raw_text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        # Char / byte-char literal vs lifetime
        if ch == "'" or (
            ch == "b"
            and i + 1 < n
            and raw_text[i + 1] == "'"
            and (i == 0 or not (raw_text[i - 1].isalnum() or raw_text[i - 1] == "_"))
        ):
            j = i + (2 if ch == "b" else 1)
            if j < n and raw_text[j] == "\\":
                k = j + 2
                while k < n and raw_text[k] != "'" and raw_text[k] != "\n" and k - j <= 32:
                    k += 1
                if k < n and raw_text[k] == "'":
                    i = k + 1
                    continue
            elif j + 1 < n and raw_text[j + 1] == "'" and raw_text[j] != "\n":
                i = j + 2
                continue
        lines[line_idx].append(ch)
        i += 1
    return ["".join(l) for l in lines]


def analyze_rs_file(path: pathlib.Path, rel: str):
    raw_text = path.read_text(encoding="utf-8")
    total_loc = len(raw_text.splitlines())
    code_lines = strip_comments_and_strings(raw_text)[:total_loc]
    stripped_code = "\n".join(code_lines)

    is_test_file = path.name == "tests.rs" or "/tests/" in rel
    depth = 0
    pdepth = 0
    bdepth = 0
    pending_cfg_test = None
    active_test_blocks = []
    test_ranges = []

    for idx, code in enumerate(code_lines, 1):
        if CFG_TEST_RE.search(code):
            if pending_cfg_test is None and not active_test_blocks:
                pending_cfg_test = (idx, depth)
        for ch in code:
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth -= 1
            elif ch == "[":
                bdepth += 1
            elif ch == "]":
                bdepth -= 1
            elif ch == "{":
                if pending_cfg_test is not None and depth == pending_cfg_test[1] and pdepth == 0 and bdepth == 0:
                    active_test_blocks.append((pending_cfg_test[0], depth))
                    pending_cfg_test = None
                depth += 1
            elif ch == ";":
                if pending_cfg_test is not None and depth == pending_cfg_test[1] and pdepth == 0 and bdepth == 0:
                    test_ranges.append((pending_cfg_test[0], idx))
                    pending_cfg_test = None
            elif ch == ",":
                if pending_cfg_test is not None and depth == pending_cfg_test[1] and depth > 0 and pdepth == 0 and bdepth == 0:
                    test_ranges.append((pending_cfg_test[0], idx))
                    pending_cfg_test = None
            elif ch == "}":
                if pending_cfg_test is not None and depth == pending_cfg_test[1] and pdepth == 0 and bdepth == 0:
                    test_ranges.append((pending_cfg_test[0], idx - 1))
                    pending_cfg_test = None
                depth -= 1
                if active_test_blocks and active_test_blocks[-1][1] == depth:
                    ts, _ = active_test_blocks.pop()
                    test_ranges.append((ts, idx))

    if depth != 0 or pdepth != 0 or bdepth != 0:
        raise RuntimeError(f"Unbalanced delimiters in {rel}: brace={depth} paren={pdepth} bracket={bdepth}")

    if is_test_file:
        prod_loc = 0
        test_loc = total_loc
    else:
        test_lines = set()
        for s, e in test_ranges:
            for ln in range(s, e + 1):
                test_lines.add(ln)
        test_loc = len(test_lines)
        prod_loc = total_loc - test_loc

    inner_allows = []
    broad_allows = []
    outer_counts = collections.Counter()
    for is_inner, attr_body in iter_attributes(stripped_code):
        for lint_path in iter_allow_expect_lints(attr_body):
            if lint_path in FORBIDDEN_BROAD_ALLOWS:
                broad_allows.append(lint_path)
                continue
            if lint_path.startswith("clippy::"):
                short = lint_path[len("clippy::") :]
                if short in TRACKED_SET:
                    if is_inner:
                        inner_allows.append(short)
                    else:
                        outer_counts[short] += 1

    return {
        "is_test_file": is_test_file,
        "total_loc": total_loc,
        "prod_loc": prod_loc,
        "test_loc": test_loc,
        "inner_allows": inner_allows,
        "broad_allows": broad_allows,
        "outer_allows": dict(sorted(outer_counts.items())),
    }


proc = subprocess.run(
    ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "--", "crates/*.rs"],
    check=True,
    capture_output=True,
    text=True,
)
rs_rels = sorted({line.strip() for line in proc.stdout.splitlines() if line.strip()})
if not rs_rels:
    print("ERROR: no Rust source files discovered under crates/", file=sys.stderr)
    sys.exit(1)

metrics = {}
for rel in rs_rels:
    p = root / rel
    if not p.is_file():
        continue
    metrics[rel] = analyze_rs_file(p, rel)

if mode == "print-baseline":
    files_entry = {}
    allows_entry = {}
    for rel in sorted(metrics):
        m = metrics[rel]
        test_cap = HARD_MAX_TEST_FILE_LOC if m["is_test_file"] else HARD_MAX_INLINE_TEST_LOC
        if m["prod_loc"] > HARD_MAX_PROD_LOC or m["test_loc"] > test_cap:
            entry = {}
            if m["prod_loc"] > HARD_MAX_PROD_LOC:
                entry["max_prod_loc"] = m["prod_loc"]
            if m["test_loc"] > test_cap:
                entry["max_test_loc"] = m["test_loc"]
            files_entry[rel] = entry
        if m["outer_allows"]:
            allows_entry[rel] = m["outer_allows"]
    doc = {
        "limits": {
            "max_prod_loc": HARD_MAX_PROD_LOC,
            "max_inline_test_loc": HARD_MAX_INLINE_TEST_LOC,
            "max_test_file_loc": HARD_MAX_TEST_FILE_LOC,
        },
        "tracked_clippy_allows": list(TRACKED_CLIPPY_ALLOWS),
        "files": files_entry,
        "clippy_allows": allows_entry,
    }
    print(json.dumps(doc, indent=2) + "\n", end="")
    sys.exit(0)

if not baseline_path.is_file():
    print(f"ERROR: structural ratchet baseline missing: {baseline_path}", file=sys.stderr)
    sys.exit(1)

baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
b_limits = baseline.get("limits", {})
if (
    b_limits.get("max_prod_loc") != HARD_MAX_PROD_LOC
    or b_limits.get("max_inline_test_loc") != HARD_MAX_INLINE_TEST_LOC
    or b_limits.get("max_test_file_loc") != HARD_MAX_TEST_FILE_LOC
):
    print("FAIL: scripts/structure-baseline.json limits drifted from scripts/check-structure.sh", file=sys.stderr)
    sys.exit(1)
if baseline.get("tracked_clippy_allows") != list(TRACKED_CLIPPY_ALLOWS):
    print(
        "FAIL: scripts/structure-baseline.json tracked_clippy_allows drifted from scripts/check-structure.sh",
        file=sys.stderr,
    )
    sys.exit(1)

b_files = baseline.get("files", {})
b_allows = baseline.get("clippy_allows", {})

failures = []

# 1. Check every active Rust file against hard caps or monotonic ratchet ceilings
for rel, m in sorted(metrics.items()):
    if m["broad_allows"]:
        failures.append(
            f"{rel}: broad lint-group suppression forbidden ({sorted(set(m['broad_allows']))}). "
            "Never silence structural lints with warnings / clippy::all / pedantic / restriction / complexity / perf / nursery."
        )
    if m["inner_allows"]:
        failures.append(
            f"{rel}: crate/module-wide #![allow/expect(clippy::...)] forbidden for tracked structural lints: {m['inner_allows']}. "
            "Use clean domain splits or typed enums instead of module-wide suppressions."
        )

    f_base = b_files.get(rel, {})
    prod_cap = f_base.get("max_prod_loc", HARD_MAX_PROD_LOC)
    test_default = HARD_MAX_TEST_FILE_LOC if m["is_test_file"] else HARD_MAX_INLINE_TEST_LOC
    test_cap = f_base.get("max_test_loc", test_default)

    if m["prod_loc"] > prod_cap:
        kind = "grandfathered ratchet ceiling" if "max_prod_loc" in f_base else "hard cap"
        failures.append(
            f"{rel}: prod_loc={m['prod_loc']} exceeds {kind} ({prod_cap}). "
            "Split cleanly by domain module (~200-450 prod LOC) rather than growing monoliths or code-golfing."
        )
    if m["test_loc"] > test_cap:
        kind = "grandfathered ratchet ceiling" if "max_test_loc" in f_base else "hard cap"
        hint = (
            "Split large test suites into focused domain test files (<= 800 LOC)."
            if m["is_test_file"]
            else "Extract inline #[cfg(test)] suites > 250 LOC into a sibling tests.rs or tests/ module."
        )
        failures.append(f"{rel}: test_loc={m['test_loc']} exceeds {kind} ({test_cap}). {hint}")

    a_base = b_allows.get(rel, {})
    for lint, count in sorted(m["outer_allows"].items()):
        allowed = a_base.get(lint, 0)
        if count > allowed:
            failures.append(
                f"{rel}: #[allow(clippy::{lint})] count={count} exceeds ratchet ceiling ({allowed}). "
                "Refactor cleanly (extract helper, context struct, or typed enum) instead of adding new suppressions."
            )

# 2. Detect stale baseline entries (deleted files, non-exceeding ceilings, or zero/unknown allows)
for rel, f_base in sorted(b_files.items()):
    if rel not in metrics:
        failures.append(f"structure-baseline.json: stale files entry for removed/renamed file '{rel}' — delete it to lock in the gain.")
        continue
    test_default = HARD_MAX_TEST_FILE_LOC if metrics[rel]["is_test_file"] else HARD_MAX_INLINE_TEST_LOC
    if "max_prod_loc" in f_base and f_base["max_prod_loc"] <= HARD_MAX_PROD_LOC:
        failures.append(f"structure-baseline.json: '{rel}' max_prod_loc ({f_base['max_prod_loc']}) <= hard cap ({HARD_MAX_PROD_LOC}) — remove it.")
    if "max_test_loc" in f_base and f_base["max_test_loc"] <= test_default:
        failures.append(f"structure-baseline.json: '{rel}' max_test_loc ({f_base['max_test_loc']}) <= hard cap ({test_default}) — remove it.")

for rel, a_base in sorted(b_allows.items()):
    if rel not in metrics:
        failures.append(f"structure-baseline.json: stale clippy_allows entry for removed/renamed file '{rel}' — delete it.")
        continue
    for lint, cap in sorted(a_base.items()):
        if lint not in TRACKED_SET:
            failures.append(f"structure-baseline.json: untracked lint '{lint}' under '{rel}'.")
        elif cap <= 0:
            failures.append(f"structure-baseline.json: non-positive allow ceiling ({cap}) for '{rel}::{lint}' — remove it.")

total_prod = sum(m["prod_loc"] for m in metrics.values())
total_test = sum(m["test_loc"] for m in metrics.values())
total_allows = sum(sum(m["outer_allows"].values()) for m in metrics.values())

if failures:
    print(f"STRUCTURE GATE: FAIL ({len(failures)} violation(s))", file=sys.stderr)
    for msg in failures:
        print(f"  - {msg}", file=sys.stderr)
    sys.exit(1)

print(
    f"PASS: structural complexity & monotonic ratchet verified "
    f"(files={len(metrics)}, prod_loc={total_prod}, test_loc={total_test}, "
    f"grandfathered_files={len(b_files)}, grandfathered_allows={total_allows})"
)
print("STRUCTURE GATE: PASS")
PY
