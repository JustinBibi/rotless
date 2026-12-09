"""Tests for rotless import and rotless export static-rule migration."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.migrate import (
    EXPORT_BEGIN_MARKER,
    EXPORT_END_MARKER,
    MAX_IMPORT_BYTES,
    run_export,
    run_import,
    split_markdown_sections,
    strip_export_blocks,
)
from rotless.store import connect_ro, search_fts
from rotless.vault import add_card


def test_split_markdown_h2_h3_fenced_code_and_mdc_frontmatter() -> None:
    sample = """---
description: "Cursor Python Rule"
globs: "*.py"
alwaysApply: true
---

# Repo Engineering Guide

This preamble has enough non-whitespace content to become its own introductory card.

## Section One

```python
## Not a heading inside backticks
# Also not a heading
print("hello")
```

### Nested H3 Guideline

~~~bash
### Not a heading inside tildes
echo "ok"
~~~

## Empty Section

<!-- comment only -->
---
"""
    s_h2 = split_markdown_sections(sample, fallback_title="fallback", split_level=2)
    titles_h2 = [s["title"] for s in s_h2]
    assert titles_h2 == ["Repo Engineering Guide", "Section One", "Empty Section"]
    assert "### Nested H3 Guideline" in s_h2[1]["body"]
    assert "## Not a heading inside backticks" in s_h2[1]["body"]
    assert s_h2[2]["is_empty"] is True

    s_h3 = split_markdown_sections(sample, fallback_title="fallback", split_level=3)
    titles_h3 = [s["title"] for s in s_h3]
    assert titles_h3 == ["Repo Engineering Guide", "Section One", "Nested H3 Guideline", "Empty Section"]

    # Untitled single-block file becomes one card titled from filename stem.
    plain = split_markdown_sections("Always run pytest before pushing.\n", fallback_title="cursorrules")
    assert len(plain) == 1
    assert plain[0]["title"] == "cursorrules"
    assert plain[0]["is_empty"] is False


def test_import_dry_run_apply_duplicates_and_fail_closed_security(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    tmp_path: Path,
) -> None:
    add_card(cfg, "Existing SQLite guidance.", title="SQLite Concurrency", tags="db", local=True, cwd=fake_git_repo)

    md_file = fake_git_repo / "CLAUDE.md"
    md_file.write_text(
        """# Project Guide

## SQLite Concurrency

Already documented rule that should be flagged duplicate.

## Safe Testing Rule

Always isolate tests with tmp_path and ROTLESS_HOME.

## Unsafe Secret Rule

Do not commit sk-proj-abcdefghijklmnop12345 or read /Users/alice/.env.

## Empty Boilerplate

---
""",
        encoding="utf-8",
    )

    # Dry-run writes zero files.
    dry = run_import(cfg, md_file, cwd=fake_git_repo, tags="imported", apply=False)
    assert dry["applied"] is False
    assert dry["counts"] == {"create": 1, "skip_duplicate": 1, "blocked_unsafe": 1, "skip_empty": 1}
    mem_dir = fake_git_repo / ".rotless" / "memories"
    before_count = len(list(mem_dir.glob("*.md")))

    # Apply creates only the safe non-duplicate card via vault.add_card.
    applied = run_import(cfg, md_file, cwd=fake_git_repo, tags="imported", verified=True, apply=True)
    assert applied["applied"] is True
    assert len(applied["created"]) == 1
    assert len(list(mem_dir.glob("*.md"))) == before_count + 1

    ro = connect_ro(cfg.db_path)
    assert ro is not None
    hits = search_fts(ro, "isolate tests tmp_path", scope="memory")
    ro.close()
    assert len(hits) == 1
    assert hits[0]["source_ref"] == "CLAUDE.md"

    # Symlink and oversize input files must be refused.
    sym_input = tmp_path / "sym.md"
    sym_input.symlink_to(md_file)
    with pytest.raises(OSError, match="symlink"):
        run_import(cfg, sym_input, cwd=fake_git_repo)

    huge_file = fake_git_repo / "HUGE.md"
    huge_file.write_text("x" * (MAX_IMPORT_BYTES + 10), encoding="utf-8")
    with pytest.raises(ValueError, match="safety limit"):
        run_import(cfg, huge_file, cwd=fake_git_repo)


def test_export_markers_safety_and_round_trip_loop_immunity(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    add_card(
        cfg,
        "Pin critical architectural decisions for fast warmup.",
        title="Pinned Architecture Rule",
        tags="arch",
        priority="pinned",
        anchors="src/app.py",
        local=True,
        cwd=fake_git_repo,
        verified=True,
    )
    unverified = add_card(
        cfg,
        "Unverified note body.",
        title="Unverified Note",
        tags="draft",
        local=True,
        cwd=fake_git_repo,
        verified=False,
    )
    # Inject a secret directly onto disk in a third project card; export must skip it fail-closed.
    leaky = add_card(
        cfg,
        "Clean initial body.",
        title="Leaky Card",
        tags="sec",
        local=True,
        cwd=fake_git_repo,
    )
    leaky_path = Path(leaky["path"])
    leaky_path.write_text(
        leaky_path.read_text(encoding="utf-8").replace("Clean initial body.", "Token sk-proj-abcdefghijklmnop12345"),
        encoding="utf-8",
    )
    # Global card tagged for this repo.
    add_card(
        cfg,
        "Global repo-tagged tip.",
        title="Global Repo Tip",
        tags=f"project:{fake_git_repo.name}",
        verified=True,
    )

    monkeypatch.chdir(fake_git_repo)
    # Default stdout export (--verified-only skips unverified card, security gate skips leaky card).
    assert main(["--home", str(cfg.data_dir), "export", "--verified-only", "--include-global"]) == 0
    out_md = capsys.readouterr().out
    assert EXPORT_BEGIN_MARKER in out_md
    assert EXPORT_END_MARKER in out_md
    assert "Pinned Architecture Rule" in out_md
    assert "Global Repo Tip" in out_md
    assert unverified["title"] not in out_md
    assert "sk-proj-" not in out_md

    # Export to new AGENTS.md file.
    agents_md = fake_git_repo / "AGENTS.md"
    res_new = run_export(cfg, output_path=agents_md, cwd=fake_git_repo)
    assert res_new["mode"] == "created"
    assert agents_md.is_file()

    # Surround the fenced block with hand-written sections and verify in-place replacement preserves them.
    custom_top = "# Team Handbook\n\nHand-written intro.\n\n"
    custom_bottom = "\nHand-written footer.\n"
    agents_md.write_text(custom_top + agents_md.read_text(encoding="utf-8").split("# AGENTS.md\n\n", 1)[1] + custom_bottom, encoding="utf-8")
    res_upd = run_export(cfg, output_path=agents_md, cwd=fake_git_repo)
    assert res_upd["mode"] == "updated_block"
    updated_text = agents_md.read_text(encoding="utf-8")
    assert updated_text.startswith(custom_top)
    assert updated_text.endswith(custom_bottom)

    # Round-trip immunity: importing AGENTS.md ignores the <!-- rotless:begin -->...<!-- rotless:end --> span.
    rt = run_import(cfg, agents_md, cwd=fake_git_repo, apply=False)
    titles_imported = [it["title"] for it in rt["items"]]
    assert "Pinned Architecture Rule" not in titles_imported
    assert all("rotless" not in t.lower() for t in titles_imported)

    # Unfenced existing file refuses overwrite by default (exit 2), allows --append / --replace.
    plain_file = fake_git_repo / "CLAUDE.md"
    plain_file.write_text("# Custom CLAUDE\n\nKeep me intact.\n", encoding="utf-8")
    assert main(["--home", str(cfg.data_dir), "export", "-o", str(plain_file)]) == 2
    capsys.readouterr()

    assert main(["--home", str(cfg.data_dir), "export", "-o", str(plain_file), "--append"]) == 0
    capsys.readouterr()
    appended_text = plain_file.read_text(encoding="utf-8")
    assert "# Custom CLAUDE" in appended_text
    assert EXPORT_BEGIN_MARKER in appended_text

    # Malformed / duplicate markers must exit 2.
    plain_file.write_text(f"{EXPORT_BEGIN_MARKER}\na\n{EXPORT_BEGIN_MARKER}\nb\n{EXPORT_END_MARKER}\n", encoding="utf-8")
    assert main(["--home", str(cfg.data_dir), "export", "-o", str(plain_file)]) == 2
    capsys.readouterr()

    # Symlink / escape outside repo must fail closed.
    outside = tmp_path / "outside.md"
    outside.write_text("do not touch", encoding="utf-8")
    sym_out = fake_git_repo / "SYM.md"
    sym_out.symlink_to(outside)
    with pytest.raises(OSError):
        run_export(cfg, output_path=sym_out, cwd=fake_git_repo)
    assert outside.read_text(encoding="utf-8") == "do not touch"

    # --max-chars must always preserve closing marker.
    bounded = run_export(cfg, max_chars=220, cwd=fake_git_repo)
    assert bounded["content"].strip().endswith(EXPORT_END_MARKER)

    # JSON output mode works cleanly.
    assert main(["--home", str(cfg.data_dir), "export", "--json"]) == 0
    exp_json = json.loads(capsys.readouterr().out)
    assert exp_json["exported_count"] >= 1


def test_export_max_chars_mid_code_fence_truncation_and_reexport(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    for fence_open, fence_close, label in (
        ("```python", "```", "Backtick Fence Rule"),
        ("~~~bash", "~~~", "Tilde Fence Rule"),
    ):
        # Use an isolated subdir file per case while resetting project memories.
        mem_dir = fake_git_repo / ".rotless" / "memories"
        if mem_dir.exists():
            for existing in mem_dir.glob("*.md"):
                existing.unlink()
        code_lines = "\n".join(f"{fence_close[0] == '~' and 'cmd' or 'line'}_{idx} = 'value_{idx}_padding_text'" for idx in range(20))
        add_card(
            cfg,
            f"Example snippet:\n\n{fence_open}\n{code_lines}\n{fence_close}\n\nAfter code.",
            title=label,
            tags="code",
            local=True,
            cwd=fake_git_repo,
            force=True,
        )

        target = fake_git_repo / f"AGENTS_{fence_close[0] == '~'}.md"
        first = run_export(cfg, output_path=target, max_chars=200, cwd=fake_git_repo)
        assert first["mode"] == "created"
        content = target.read_text(encoding="utf-8")
        assert content.count(EXPORT_BEGIN_MARKER) == 1
        assert content.count(EXPORT_END_MARKER) == 1
        assert content.strip().endswith(EXPORT_END_MARKER)
        assert f"\n{fence_close}\n" in content

        # Re-exporting must locate the marker pair cleanly without malformed-marker errors.
        second = run_export(cfg, output_path=target, max_chars=200, cwd=fake_git_repo)
        assert second["mode"] == "updated_block"

        # Round-trip import must ignore the truncated export block completely.
        rt = run_import(cfg, target, cwd=fake_git_repo, apply=False)
        assert all(label not in it["title"] for it in rt["items"])


def test_export_marker_injection_and_strip_export_blocks_fence_and_unclosed(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    add_card(
        cfg,
        (
            "Do not let this marker escape:\n"
            f"{EXPORT_END_MARKER}\n"
            "## Injected Section\n\n"
            "This text must never leak into rotless import.\n"
            f"{EXPORT_BEGIN_MARKER}\n"
        ),
        title=f"Marker Edge {EXPORT_END_MARKER}",
        tags="security",
        local=True,
        cwd=fake_git_repo,
    )

    target = fake_git_repo / "AGENTS.md"
    res = run_export(cfg, output_path=target, cwd=fake_git_repo)
    assert res["mode"] == "created"
    raw = target.read_text(encoding="utf-8")
    assert raw.count(EXPORT_BEGIN_MARKER) == 1
    assert raw.count(EXPORT_END_MARKER) == 1

    # Re-exporting must succeed in-place.
    res2 = run_export(cfg, output_path=target, cwd=fake_git_repo)
    assert res2["mode"] == "updated_block"

    # Round-trip import must not see the injected section or exported card.
    rt = run_import(cfg, target, cwd=fake_git_repo, apply=False)
    titles = [it["title"] for it in rt["items"]]
    assert "Injected Section" not in titles
    assert all("Marker Edge" not in t for t in titles)

    # strip_export_blocks tracks fenced code blocks inside an active export span.
    fenced_sample = (
        "# Before\n\n"
        f"{EXPORT_BEGIN_MARKER}\n"
        "```markdown\n"
        f"{EXPORT_END_MARKER}\n"
        "```\n"
        "Still inside export.\n"
        f"{EXPORT_END_MARKER}\n\n"
        "## After\n\nKeep this section.\n"
    )
    stripped = strip_export_blocks(fenced_sample)
    assert "Still inside export." not in stripped
    assert "## After" in stripped
    assert "Keep this section." in stripped

    # Unclosed begin marker must raise ValueError instead of swallowing trailing content.
    unclosed = f"# Intro\n\n{EXPORT_BEGIN_MARKER}\n## Exported\n\n## Important Manual Note\nDo not swallow.\n"
    with pytest.raises(ValueError, match="Unclosed"):
        strip_export_blocks(unclosed)

    broken_file = fake_git_repo / "BROKEN.md"
    broken_file.write_text(unclosed, encoding="utf-8")
    with pytest.raises(ValueError, match="Unclosed"):
        run_import(cfg, broken_file, cwd=fake_git_repo, apply=False)


def test_export_preserves_crlf_on_splice_and_append(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    add_card(
        cfg,
        "Always preserve line endings on Windows repositories.",
        title="Line Ending Rule",
        tags="git",
        local=True,
        cwd=fake_git_repo,
    )

    # Splicing into an existing CRLF file with markers must keep CRLF everywhere.
    spliced = fake_git_repo / "AGENTS.md"
    spliced.write_bytes(
        b"# Top\r\n\r\n"
        + EXPORT_BEGIN_MARKER.encode("utf-8")
        + b"\r\nold content\r\n"
        + EXPORT_END_MARKER.encode("utf-8")
        + b"\r\n\r\n# Bottom\r\n"
    )
    res_upd = run_export(cfg, output_path=spliced, cwd=fake_git_repo)
    assert res_upd["mode"] == "updated_block"
    spliced_bytes = spliced.read_bytes()
    assert b"\r\n" in spliced_bytes
    assert b"\n" not in spliced_bytes.replace(b"\r\n", b"")
    assert b"Line Ending Rule" in spliced_bytes
    assert b"# Top\r\n" in spliced_bytes
    assert b"# Bottom\r\n" in spliced_bytes

    # Appending into an existing CRLF file without markers must also keep CRLF everywhere.
    appended = fake_git_repo / "CLAUDE.md"
    appended.write_bytes(b"# Custom CLAUDE\r\n\r\nKeep CRLF intact.\r\n")
    res_app = run_export(cfg, output_path=appended, append=True, cwd=fake_git_repo)
    assert res_app["mode"] == "appended"
    appended_bytes = appended.read_bytes()
    assert b"\r\n" in appended_bytes
    assert b"\n" not in appended_bytes.replace(b"\r\n", b"")
    assert b"Line Ending Rule" in appended_bytes


def test_import_resolves_relative_file_path_against_cwd(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    docs_dir = fake_git_repo / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    rel_file = docs_dir / "RULES.md"
    rel_file.write_text("## Relative Path Rule\n\nResolve relative import paths using cwd.\n", encoding="utf-8")

    # Change process working directory away from fake_git_repo.
    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()
    monkeypatch.chdir(other_dir)

    plan = run_import(cfg, "docs/RULES.md", cwd=fake_git_repo, apply=False)
    assert plan["counts"]["create"] == 1
    assert plan["source_ref"] == "docs/RULES.md"
    assert Path(plan["source_file"]) == rel_file


def test_export_chunks_fallback_skips_unsafe_card_instead_of_redacting(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    safe_card = add_card(
        cfg,
        "Safe global rule for this repository.",
        title="Safe Global Rule",
        tags=f"project:{fake_git_repo.name}",
    )
    leaky_card = add_card(
        cfg,
        "Initial clean global body.",
        title="Leaky Chunk Fallback Card",
        tags=f"project:{fake_git_repo.name}",
    )

    # Remove the leaky global card from disk so export falls back to SQLite chunks,
    # and place an unredacted secret in chunks.raw_text.
    Path(leaky_card["path"]).unlink()
    conn = sqlite3.connect(str(cfg.db_path))
    try:
        conn.execute(
            "UPDATE chunks SET raw_text = ? WHERE doc_id = ?",
            ("Leaked secret token sk-proj-abcdefghijklmnop12345 in chunk.", leaky_card["id"]),
        )
        conn.commit()
    finally:
        conn.close()

    res = run_export(cfg, include_global=True, cwd=fake_git_repo)
    assert res["skipped_unsafe"] >= 1
    assert safe_card["title"] in res["content"]
    assert leaky_card["title"] not in res["content"]
    assert "[REDACTED]" not in res["content"]
    assert "sk-proj-" not in res["content"]
