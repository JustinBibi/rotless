"""Tests for Read-Only External Knowledge Collections ([collections] / --scope reference)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest

import rotless.sources as sources_mod
from rotless.cli import main
from rotless.config import find_unknown_config_keys, load_config
from rotless.doctor import run_doctor
from rotless.lint import fix_lint_issues, run_lint
from rotless.mcp_server import serve_stdio
from rotless.store import connect_ro
from rotless.sync import maybe_auto_sync, run_sync
from rotless.vault import add_card, archive_card, delete_card, edit_card, promote_card, supersede_card, verify_card
from rotless.warmup import run_warmup


def _write_config(cfg_path: Path, text: str) -> None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(text, encoding="utf-8")
    os.chmod(cfg_path, 0o600)


def test_collections_config_validation_and_unknown_keys(rotless_home: Path, tmp_path: Path, capsys) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    _write_config(
        rotless_home / "config.toml",
        f"""
config_version = 1

[collections.obsidian]
path = "{vault}"
glob = ["**/*.md"]
ignore = [".obsidian/**", ".trash/**"]
include_in_all = true
max_files = 100
max_bytes = 65536
unknown_sub = 123

[collections.rel_bad]
path = "relative/path"

[collections."Bad Name!"]
path = "{vault}"

[collections.bad_types]
path = "{vault}"
include_in_all = "yes"
""",
    )
    cfg = load_config(rotless_home)
    err = capsys.readouterr().err
    assert "unknown config key '[collections.obsidian].unknown_sub'" in err
    assert "must be absolute" in err
    assert "Invalid collection name" in err
    assert "include_in_all must be a boolean" in err
    assert set(cfg.collections.keys()) == {"obsidian"}
    assert cfg.collections["obsidian"].include_in_all is True
    assert cfg.included_collection_names == frozenset({"obsidian"})

    import tomllib

    raw = tomllib.loads((rotless_home / "config.toml").read_text(encoding="utf-8"))
    assert "[collections.obsidian].unknown_sub" in find_unknown_config_keys(raw)


def test_collection_scanner_glob_ignore_symlink_and_frontmatter(
    rotless_home: Path,
    tmp_path: Path,
) -> None:
    obs_dir = tmp_path / "obsidian_vault"
    obs_dir.mkdir()
    (obs_dir / ".obsidian").mkdir()
    (obs_dir / ".obsidian" / "workspace.md").write_text("# Ignore me\nobsidian internal", encoding="utf-8")
    (obs_dir / ".trash").mkdir()
    (obs_dir / ".trash" / "deleted.md").write_text("# Deleted\ntrash note", encoding="utf-8")
    (obs_dir / "sub").mkdir()

    # File with full YAML frontmatter.
    (obs_dir / "sub" / "raft.md").write_text(
        """---
title: "Raft Consensus Notes"
tags: ["distributed", "raft"]
aliases: ["leader-election"]
url: "https://raft.github.io/"
summary: "Summary of Raft safety properties."
date: "2026-12-01"
---

Term monotonicity ensures safety in distributed consensus.
""",
        encoding="utf-8",
    )
    # File without frontmatter: falls back to H1 heading.
    (obs_dir / "top_h1.md").write_text("# Top Level H1 Title\n\nPlain markdown body token_h1_alpha.\n", encoding="utf-8")
    # File without frontmatter or H1: falls back to filename stem.
    (obs_dir / "stem_only.md").write_text("Just body text token_stem_beta without heading.\n", encoding="utf-8")
    # Oversized file (> max_bytes) should be skipped.
    (obs_dir / "huge.md").write_text("x" * 2000, encoding="utf-8")
    # Symlink file & symlink directory pointing outside must be skipped.
    outside = tmp_path / "secret_outside.md"
    outside.write_text("# Outside\nsecret_escape_token\n", encoding="utf-8")
    (obs_dir / "link_file.md").symlink_to(outside)
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "nested.md").write_text("# Escaped Dir\nescaped_dir_token\n", encoding="utf-8")
    (obs_dir / "link_dir").symlink_to(outside_dir)

    _write_config(
        rotless_home / "config.toml",
        f"""
[collections.obs]
path = "{obs_dir}"
max_bytes = 1024
""",
    )
    cfg = load_config(rotless_home)
    assert cfg.collections["obs"].include_in_all is False

    res = run_sync(cfg, scope="reference")
    assert res["scopes"]["reference"]["updated"] == 3

    conn = connect_ro(cfg.db_path)
    assert conn is not None
    try:
        rows = {
            r["doc_id"]: dict(r)
            for r in conn.execute("SELECT * FROM documents WHERE scope = 'reference'").fetchall()
        }
    finally:
        conn.close()

    assert set(rows.keys()) == {
        "ref:obs:sub/raft.md",
        "ref:obs:top_h1.md",
        "ref:obs:stem_only.md",
    }
    raft = rows["ref:obs:sub/raft.md"]
    assert raft["title"] == "Raft Consensus Notes"
    assert raft["source"] == "obs"
    assert raft["origin"] == "global"
    assert raft["source_ref"] == "https://raft.github.io/"
    assert raft["updated_at"] == "2026-12-01T00:00:00Z"
    assert json.loads(raft["aliases"]) == ["leader-election"]

    assert rows["ref:obs:top_h1.md"]["title"] == "Top Level H1 Title"
    assert rows["ref:obs:top_h1.md"]["source_ref"] == "top_h1.md"
    assert rows["ref:obs:stem_only.md"]["title"] == "stem_only"

    # Incremental re-sync skips unchanged files and removes deleted files.
    res2 = run_sync(cfg, scope="reference")
    assert res2["scopes"]["reference"]["updated"] == 0
    assert res2["scopes"]["reference"]["skipped"] == 3

    (obs_dir / "stem_only.md").unlink()
    res3 = run_sync(cfg, scope="reference")
    assert res3["scopes"]["reference"]["removed"] == 1


def test_collections_search_include_in_all_autosync_warmup_readonly_and_mcp(
    rotless_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    obs_dir = tmp_path / "obs"
    docs_dir = tmp_path / "docs"
    obs_dir.mkdir()
    docs_dir.mkdir()

    obs_file = obs_dir / "architecture.md"
    obs_orig = "---\ntitle: \"Obsidian Vault Note\"\ntags: [\"arch\"]\n---\n\nUnique token obsidian_only_marker.\n"
    obs_file.write_text(obs_orig, encoding="utf-8")

    docs_file = docs_dir / "guide.md"
    docs_file.write_text("# Guide\n\nUnique marker docs_included_marker and quasar_col_nexus.\n", encoding="utf-8")
    (obs_dir / "shared.md").write_text("# Obs Shared\n\nAlso has quasar_col_nexus.\n", encoding="utf-8")

    _write_config(
        rotless_home / "config.toml",
        f"""
[collections.obs]
path = "{obs_dir}"
include_in_all = false

[collections.docs]
path = "{docs_dir}"
include_in_all = true
""",
    )
    cfg = load_config(rotless_home)
    add_card(cfg, "Memory card with quasar_col_nexus and global tag.", tags="global,arch", title="Mem Card")

    # Targeted sync --collection obs only syncs obs, not docs.
    rc_sync = main(["--home", str(rotless_home), "sync", "--scope", "reference", "--collection", "obs", "--json"])
    assert rc_sync == 0
    sync_obs = json.loads(capsys.readouterr().out)
    assert sync_obs["scopes"]["reference"]["updated"] == 2

    # Sync docs via full sync --scope all.
    rc_sync_all = main(["--home", str(rotless_home), "sync", "--scope", "all", "--json"])
    assert rc_sync_all == 0
    sync_all = json.loads(capsys.readouterr().out)
    assert sync_all["scopes"]["reference"]["updated"] == 1
    assert sync_all["scopes"]["reference"]["skipped"] == 2

    # maybe_auto_sync must NEVER invoke collect_references.
    def _forbid_refs(*args, **kwargs):
        raise AssertionError("maybe_auto_sync must never scan reference collections")

    import rotless.sync as sync_mod

    with monkeypatch.context() as mp:
        mp.setattr(sources_mod, "collect_references", _forbid_refs)
        mp.setattr(sync_mod, "collect_references", _forbid_refs)
        assert maybe_auto_sync(cfg, scope="reference") is False
        maybe_auto_sync(cfg, scope="all")

    # Default --scope all includes docs (include_in_all=true) + memory, excludes obs (include_in_all=false).
    assert main(["--home", str(rotless_home), "search", "quasar_col_nexus", "--no-sync", "--json"]) == 0
    all_hits = json.loads(capsys.readouterr().out)["results"]
    all_ids = {h["doc_id"] for h in all_hits}
    assert "ref:docs:guide.md" in all_ids
    assert "ref:obs:shared.md" not in all_ids
    assert any(h["scope"] == "memory" for h in all_hits)

    # --scope reference recalls both obs and docs.
    assert main(["--home", str(rotless_home), "search", "quasar_col_nexus", "--scope", "reference", "--json"]) == 0
    ref_hits = json.loads(capsys.readouterr().out)["results"]
    assert {h["doc_id"] for h in ref_hits} == {"ref:docs:guide.md", "ref:obs:shared.md"}

    # --collection obs recalls only obs and wraps in nonce fence in text output.
    assert main(["--home", str(rotless_home), "search", "obsidian_only_marker", "--collection", "obs"]) == 0
    text_out = capsys.readouterr().out
    assert "<untrusted-memory-" in text_out
    assert 'trust="reference-collection"' in text_out

    # Conflicting --scope memory --collection obs exits 2.
    assert main(["--home", str(rotless_home), "search", "x", "--scope", "memory", "--collection", "obs"]) == 2
    capsys.readouterr()

    # rotless ls --scope reference --collection docs.
    assert main(["--home", str(rotless_home), "ls", "--scope", "reference", "--collection", "docs", "--json"]) == 0
    ls_out = json.loads(capsys.readouterr().out)
    assert [it["doc_id"] for it in ls_out["items"]] == ["ref:docs:guide.md"]

    # rotless show <ref-doc-id> works read-only.
    assert main(["--home", str(rotless_home), "show", "ref:obs:architecture.md"]) == 0
    assert "Obsidian Vault Note" in capsys.readouterr().out

    # Warmup must NEVER inject reference documents.
    warm = run_warmup(cfg)
    assert "obsidian_only_marker" not in warm["context_text"]
    assert "docs_included_marker" not in warm["context_text"]

    # Read-only guarantee: write paths & lint --fix reject or never touch reference docs.
    with pytest.raises(ValueError, match="non-memory"):
        edit_card(cfg, "ref:obs:architecture.md", title="Mutated")
    with pytest.raises(ValueError, match="non-memory"):
        delete_card(cfg, "ref:obs:architecture.md")
    with pytest.raises(ValueError, match="non-memory"):
        archive_card(cfg, "ref:obs:architecture.md")
    with pytest.raises(ValueError, match="non-memory"):
        verify_card(cfg, "ref:obs:architecture.md")
    with pytest.raises(ValueError, match="non-memory"):
        supersede_card(cfg, "ref:obs:architecture.md", new_content="x")
    with pytest.raises(ValueError, match="non-memory"):
        promote_card(cfg, "ref:obs:architecture.md")
    assert run_lint(cfg)["total_memories"] == 1
    assert fix_lint_issues(cfg, apply=True)["fix_count"] == 0
    assert obs_file.read_text(encoding="utf-8") == obs_orig

    # MCP rotless_search & rotless_show for reference docs.
    inp = io.StringIO(
        "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "rotless_search", "arguments": {"query": "obsidian_only_marker", "collection": "obs"}}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rotless_show", "arguments": {"id": "ref:obs:architecture.md"}}}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "rotless_search", "arguments": {"query": "x", "scope": "memory", "collection": "obs"}}}),
            ]
        )
        + "\n"
    )
    out = io.StringIO()
    err = io.StringIO()
    assert serve_stdio(cfg, read_only=True, in_stream=inp, out_stream=out, err_stream=err) == 0
    resps = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    search_txt = resps[0]["result"]["content"][0]["text"]
    assert "<untrusted-memory-" in search_txt
    assert 'trust="reference-collection"' in search_txt
    assert "Obsidian Vault Note" in search_txt

    show_txt = resps[1]["result"]["content"][0]["text"]
    assert "<untrusted-memory-" in show_txt
    assert "Unique token obsidian_only_marker" in show_txt
    assert resps[2]["result"]["isError"] is True

    # Removing collection from config cleans up orphaned reference rows on sync --scope all.
    _write_config(rotless_home / "config.toml", "config_version = 1\n")
    cfg_empty = load_config(rotless_home)
    clean_res = run_sync(cfg_empty, scope="all")
    assert clean_res["scopes"]["reference"]["removed"] == 3


def test_doctor_collections_check_reports_missing_symlink_and_healthy(
    rotless_home: Path,
    tmp_path: Path,
) -> None:
    good_dir = tmp_path / "good_col"
    good_dir.mkdir()
    missing_dir = tmp_path / "missing_col"
    real_target = tmp_path / "real_target"
    real_target.mkdir()
    sym_dir = tmp_path / "sym_col"
    sym_dir.symlink_to(real_target)

    _write_config(
        rotless_home / "config.toml",
        f"""
[collections.good]
path = "{good_dir}"

[collections.missing]
path = "{missing_dir}"

[collections.sym]
path = "{sym_dir}"
""",
    )
    cfg = load_config(rotless_home)
    rep = run_doctor(cfg, home=tmp_path)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["collections"]["status"] == "fail"
    assert by_id["collections"]["details"]["symlinks"][0]["collection"] == "sym"
    assert by_id["collections"]["details"]["unreadable"][0]["collection"] == "missing"


def test_collection_non_iso_date_empty_file_cleanup_and_show_unconfigured(
    rotless_home: Path,
    tmp_path: Path,
    capsys,
) -> None:
    col_dir = tmp_path / "notes"
    col_dir.mkdir()
    doc_path = col_dir / "weird_date.md"
    doc_path.write_text(
        "---\ntitle: Weird Date Note\ndate: TBD\n---\n\nBody with weird_date_marker.\n",
        encoding="utf-8",
    )

    _write_config(
        rotless_home / "config.toml",
        f"""
[collections.notes]
path = "{col_dir}"
""",
    )
    cfg = load_config(rotless_home)
    res1 = run_sync(cfg, scope="reference")
    assert res1["scopes"]["reference"]["updated"] == 1

    # Non-ISO frontmatter date must fall back to ISO mtime, never literal "TBD".
    assert main(["--home", str(rotless_home), "ls", "--scope", "reference", "--json"]) == 0
    ls_out = json.loads(capsys.readouterr().out)
    assert len(ls_out["items"]) == 1
    upd = ls_out["items"][0]["updated_at"]
    assert upd != "TBD" and upd.endswith("Z") and "T" in upd

    # Second sync without modification hits mtime fast-skip path.
    res2 = run_sync(cfg, scope="reference")
    assert res2["scopes"]["reference"]["updated"] == 0
    assert res2["scopes"]["reference"]["skipped"] == 1

    # Emptying a previously indexed reference file removes its stale DB row on next sync.
    doc_path.write_text("   \n", encoding="utf-8")
    res3 = run_sync(cfg, scope="reference")
    assert res3["scopes"]["reference"]["removed"] == 1

    # Re-populate, sync, then remove collection from config: CLI show must reject exit code 2.
    doc_path.write_text("# Reborn\n\nReborn content.\n", encoding="utf-8")
    run_sync(cfg, scope="reference")
    _write_config(rotless_home / "config.toml", "config_version = 1\n")
    assert main(["--home", str(rotless_home), "show", "ref:notes:weird_date.md"]) == 2
    err_txt = capsys.readouterr().err
    assert "not configured" in err_txt
