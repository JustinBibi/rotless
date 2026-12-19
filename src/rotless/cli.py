"""Command-line interface for rotless with lazy subcommand imports."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import load_config


def _warn(msg: str) -> None:
    print(f"[rotless] WARN: {msg}", file=sys.stderr)


def _cmd_warmup(args: argparse.Namespace) -> int:
    from .warmup import emit_warmup_output, resolve_warmup_cwd, run_warmup

    cfg = load_config(args.home, quiet=True)
    cwd = resolve_warmup_cwd(args.cwd)
    res = run_warmup(
        cfg,
        cwd=cwd,
        budget=args.budget,
        explain=args.explain,
        git_diff_boost=args.git_diff,
        nudge_only=args.nudge_only,
    )
    return emit_warmup_output(res, fmt=args.format, explain=args.explain)


def _cmd_init(args: argparse.Namespace) -> int:
    from .integrations import run_init

    cfg = load_config(args.home)
    agents = [a.strip() for a in args.agents.split(",") if a.strip()] if args.agents else None
    try:
        return run_init(
            cfg,
            agents=agents,
            bin_path=args.bin_path,
            dry_run=args.dry_run,
            uninstall=args.uninstall,
            yes=args.yes,
            no_scan=args.no_scan,
            as_json=args.json,
        )
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_import(args: argparse.Namespace) -> int:
    import json

    from .migrate import run_import

    cfg = load_config(args.home)
    try:
        res = run_import(
            cfg,
            args.file,
            split_level=args.split_level,
            local=args.local,
            global_vault=args.global_vault,
            tags=args.tags,
            card_type=args.type,
            priority=args.priority,
            verified=args.verified,
            force=args.force,
            allow_redacted=args.allow_redacted,
            apply=args.apply,
        )
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if res.get("notice"):
        print(f"[rotless] {res['notice']}", file=sys.stderr)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    mode_tag = "[applied]" if res["applied"] else "[dry-run]"
    c = res["counts"]
    print(
        f"rotless import {mode_tag} {res['source_file']} -> {res['target_origin']}: "
        f"create={c['create']}, skip_duplicate={c['skip_duplicate']}, "
        f"blocked_unsafe={c['blocked_unsafe']}, skip_empty={c['skip_empty']}"
    )
    for item in res["items"]:
        print(f"  - [{item['action']}] {item['title']} ({item['char_count']} chars): {item['reason']}")
    if not res["applied"] and c["create"] > 0:
        print("\nPass --apply to write imported cards.")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .migrate import run_export

    cfg = load_config(args.home)
    try:
        res = run_export(
            cfg,
            fmt=args.format,
            output_path=args.output,
            append=args.append,
            replace=args.replace,
            verified_only=args.verified_only,
            include_global=args.include_global,
            max_chars=args.max_chars,
        )
    except (ValueError, OSError, CASConflictError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if res.get("untrusted_notice"):
        print(res["untrusted_notice"], file=sys.stderr)
    if res["skipped_unsafe"] > 0:
        print(
            f"[rotless] WARN: skipped {res['skipped_unsafe']} unsafe card(s) containing secrets or workstation paths.",
            file=sys.stderr,
        )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.output:
        print(
            f"Exported {res['exported_count']} card(s) ({res['char_count']} chars) "
            f"[{res['mode']}] -> {res['output_path']}"
        )
        return 0
    sys.stdout.write(res["content"])
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    import json

    from .mcp_server import build_mcp_config, serve_stdio

    if args.print_config:
        print(
            json.dumps(
                build_mcp_config(read_only=args.read_only, cwd=args.cwd, home=args.home or None),
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    cfg = load_config(args.home, quiet=True)
    default_cwd = Path(args.cwd).expanduser() if args.cwd else None
    return serve_stdio(cfg, read_only=args.read_only, default_cwd=default_cwd)


def _cmd_sync(args: argparse.Namespace) -> int:
    from .sync import run_sync

    cfg = load_config(args.home)

    def _progress(msg: str) -> None:
        print(msg, file=sys.stderr)

    try:
        res = run_sync(
            cfg,
            scope=args.scope,
            collection=args.collection or None,
            no_embed=args.no_embed,
            dry_run=args.dry_run,
            force=args.force,
            warn=_warn,
            progress=None if args.json else _progress,
        )
    except (ValueError, TimeoutError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    if args.json:
        import json

        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    prefix = "[dry-run] " if args.dry_run else ""
    for sc, info in res["scopes"].items():
        print(
            f"{prefix}Synced {sc}: updated={info['updated']}, skipped={info['skipped']}, "
            f"removed={info['removed']}"
        )
    emb = res.get("embedding")
    if isinstance(emb, dict):
        print(
            f"Embedding: embedded={emb['embedded']}, reused={emb['reused']}, "
            f"remaining={emb['remaining']} (batches={emb['batches_completed']}/{emb['batches_total']})"
        )
    return 0


def _cmd_add(args: argparse.Namespace) -> int:
    import json

    from .vault import DuplicateCardError, add_card

    cfg = load_config(args.home)
    raw_content = sys.stdin.read() if args.content == "-" else args.content
    try:
        res = add_card(
            cfg,
            raw_content,
            tags=args.tags or "",
            aliases=args.aliases or "",
            title=args.title,
            card_type=args.type,
            priority=args.priority,
            anchors=args.anchors,
            local=args.local,
            stale_after=args.stale_after,
            verified=args.verified,
            source_session=args.source_session,
            source_ref=args.source_ref,
            from_candidate=args.from_candidate,
            force=args.force,
            allow_redacted=args.allow_redacted,
            auto_project_tag=not args.no_project_tag,
        )
    except DuplicateCardError as exc:
        print(f"Duplicate warning ({exc.report['create_safety']}): similar active memory found.", file=sys.stderr)
        for m in exc.report["matches"]:
            print(f"  - {m['doc_id']} | {m['title']} ({m['reason']})", file=sys.stderr)
        print("Pass --force to create anyway, or use `rotless supersede`.", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Added {res['id']} ({res['origin']}) -> {res['path']}")
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    import json
    import secrets
    import time

    from .fs_atomic import find_git_context, sha256_text
    from .retrieval import search_hybrid, validate_rerank_request
    from .store import connect_ro
    from .sync import maybe_auto_sync
    from .text_utils import fence_untrusted, normalize_tags, parse_since_cutoff

    t0 = time.monotonic()
    cfg = load_config(args.home)
    query = (args.query_pos or args.query or "").strip()
    collection = (args.collection or "").strip() or None
    if collection is not None and args.scope in ("memory", "session"):
        print(f"Error: --collection '{collection}' cannot be combined with --scope {args.scope}.", file=sys.stderr)
        return 2
    effective_scope = "reference" if collection is not None else args.scope

    req_tags = normalize_tags(args.tags or "")
    has_filters = any([req_tags, args.type, args.status, args.origin, args.since, collection])
    if not query and not has_filters:
        print(
            "Error: provide a search query or at least one filter (--tags/--type/--status/--origin/--since/--collection)",
            file=sys.stderr,
        )
        return 2

    try:
        validate_rerank_request(cfg, query, rerank=args.rerank_override)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.since:
        try:
            parse_since_cutoff(args.since)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if not args.no_sync and effective_scope != "reference":
        sync_scope = "all" if effective_scope in ("all", "session") else "memory"
        try:
            maybe_auto_sync(cfg, scope=sync_scope, warn=_warn)
        except TimeoutError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    git_ctx = find_git_context()
    repo_key = sha256_text(str(git_ctx[1].resolve()))[:8] if git_ctx else ""

    conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    retrieval_mode = "fts"
    fallback_reason = ""
    if conn is None:
        hits: list[dict[str, Any]] = []
    else:
        try:
            search_res = search_hybrid(
                conn,
                cfg,
                query,
                scope=effective_scope,
                tags=req_tags,
                card_type=args.type or None,
                status=args.status or None,
                origin=args.origin or None,
                since=args.since or None,
                collection=collection,
                included_collections=cfg.included_collection_names,
                limit=args.limit,
                expand=args.expand,
                collapse_docs=not args.all_chunks,
                current_repo_key=repo_key,
                no_hybrid=args.no_hybrid,
                rerank=args.rerank_override,
            )
            hits = search_res["hits"]
            retrieval_mode = str(search_res["retrieval_mode"])
            fallback_reason = str(search_res.get("fallback_reason") or "")
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        finally:
            conn.close()

    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)
    if args.json:
        payload: dict[str, Any] = {
            "total": len(hits),
            "elapsed_ms": elapsed_ms,
            "retrieval_mode": retrieval_mode,
            "results": hits,
        }
        if fallback_reason:
            payload["fallback_reason"] = fallback_reason
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if fallback_reason:
        _warn(f"retrieval fallback ({retrieval_mode}): {fallback_reason}")

    mode_tag = f" [mode={retrieval_mode}]" if retrieval_mode != "fts" else ""
    print(f"Found {len(hits)} result(s){mode_tag} ({elapsed_ms} ms)")
    nonce = secrets.token_hex(6)
    for idx, h in enumerate(hits, 1):
        tags_str = ", ".join(h["tags"]) if h["tags"] else "-"
        badges: list[str] = []
        status = str(h.get("status") or "stable").lower()
        if status in ("superseded", "deprecated", "archived"):
            sup = h.get("superseded_by")
            badges.append(f"{status.upper()} -> {sup}" if sup else status.upper())
        if h.get("is_stale"):
            badges.append("STALE")
        badge_str = f" [{' | '.join(badges)}]" if badges else ""
        print(f"\n[{idx}] ({h['scope']}/{h['origin']}) {h['title']}{badge_str} | score={h['score']}")
        print(f"    id: {h['doc_id']} | tags: {tags_str}")
        if h.get("aliases"):
            print(f"    aliases: {', '.join(h['aliases'])}")
        if h["source_session"]:
            print(f"    session: {h['source_session']}")
        body = h.get("expanded_text") or h.get("text") or ""
        snippet = body if args.expand else (body[:320] + ("..." if len(body) > 320 else ""))
        if not args.raw_output:
            if h["origin"] == "project":
                trust = "project-repo"
            elif h["scope"] == "session":
                trust = "session-log"
            elif h["scope"] == "reference":
                trust = "reference-collection"
            else:
                trust = "global-user"
            snippet = fence_untrusted(str(h["doc_id"]), snippet, trust=trust, nonce=nonce)
        for line in snippet.splitlines():
            print(f"    | {line}")
    return 0


def _cmd_supersede(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .vault import supersede_card

    cfg = load_config(args.home)
    new_content = args.new_content
    if new_content == "-":
        new_content = sys.stdin.read()
    try:
        res = supersede_card(
            cfg,
            args.old_id,
            by_id=args.by or None,
            new_content=new_content,
            tags=args.tags or "",
            title=args.title,
            from_candidate=args.from_candidate,
            apply=args.apply,
        )
    except (LookupError, ValueError, OSError, CASConflictError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, LookupError) else 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if not res["applied"]:
        print(f"[dry-run] Would supersede {res['old_doc_id']} -> {res['new_doc_id']} (pass --apply to write)")
        print(res["diff"])
        return 0
    print(f"Superseded {res['old_doc_id']} -> {res['new_doc_id']}")
    return 0


def _cmd_trust(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import find_git_context, resolve_project_memories_dir, safe_iter_markdown, sha256_text
    from .store import connect_ro, connect_rw, list_registered_projects, trust_project

    cfg = load_config(args.home)
    if args.list:
        conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
        items = list_registered_projects(conn, trusted_only=True) if conn else []
        if conn:
            conn.close()
        if args.json:
            print(json.dumps({"trusted_projects": items}, ensure_ascii=False, indent=2))
            return 0
        if not items:
            print("No trusted project overlays.")
            return 0
        for p in items:
            print(f"- {p['repo_name']} ({p['project_root']}) | trusted_at={p['trusted_at']}")
        return 0

    target = Path(args.path).expanduser() if args.path else Path.cwd()
    git_ctx = find_git_context(target)
    if git_ctx is None:
        print(f"Error: {target} is not inside a git repository.", file=sys.stderr)
        return 2
    project_root, common_dir, repo_name = git_ctx
    mem_dir = resolve_project_memories_dir(project_root)
    files = safe_iter_markdown(mem_dir, max_files=200, max_bytes=65536) if mem_dir is not None else []

    conn = connect_rw(cfg.db_path)
    try:
        repo_key = sha256_text(str(common_dir.resolve()))[:8]
        ts = trust_project(conn, project_root, repo_key, repo_name)
        conn.commit()
    finally:
        conn.close()

    from .sync import maybe_auto_sync

    maybe_auto_sync(cfg, scope="memory", cwd=project_root, warn=_warn)
    if args.json:
        print(
            json.dumps(
                {
                    "trusted": True,
                    "repo_name": repo_name,
                    "project_root": str(project_root),
                    "memory_files": len(files),
                    "trusted_at": ts,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    print(f"Trusted {repo_name} ({project_root}) [{len(files)} memory file(s)].")
    return 0


def _cmd_untrust(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import find_git_context
    from .store import connect_rw, untrust_project

    cfg = load_config(args.home)
    target = Path(args.path).expanduser() if args.path else Path.cwd()
    git_ctx = find_git_context(target)
    proj_root = git_ctx[0] if git_ctx else target.resolve()

    conn = connect_rw(cfg.db_path)
    try:
        changed = untrust_project(conn, proj_root)
        conn.commit()
    finally:
        conn.close()

    if args.json:
        print(json.dumps({"untrusted": changed, "project_root": str(proj_root)}, ensure_ascii=False, indent=2))
        return 0
    print(f"Untrusted {proj_root}." if changed else f"Not trusted: {proj_root}")
    return 0


def _emit_lint_structured(
    report: dict[str, Any],
    payload: dict[str, Any],
    fmt: str,
) -> int | None:
    import json

    from .lint import format_lint_github

    if fmt == "json":
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0 if report["is_healthy"] else 1
    if fmt == "github":
        gh = format_lint_github(report)
        if gh:
            print(gh)
        return 0 if report["is_healthy"] else 1
    return None


def _cmd_doctor(args: argparse.Namespace) -> int:
    import json

    from .doctor import fix_doctor_issues, run_doctor

    if args.apply and not args.fix:
        print("Error: --apply requires --fix.", file=sys.stderr)
        return 2

    cfg = load_config(args.home, quiet=True)
    if args.fix:
        try:
            res = fix_doctor_issues(cfg, apply=args.apply)
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        for warning in res.get("warnings") or []:
            _warn(str(warning))
        rep = res["report"]
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if rep["fail_count"] == 0 else 1
        mode_tag = "[applied]" if res["applied"] else "[dry-run]"
        print(f"rotless doctor --fix {mode_tag}: fixes={res['fix_count']}")
        for fix in res["fixes"]:
            kind = fix["kind"]
            if kind == "permission":
                print(f"  - chmod {fix['from_mode']} -> {fix['to_mode']}: {fix['path']}")
            elif kind == "prune_orphaned_project":
                print(f"  - prune orphaned project: {fix['project_root']}")
            else:
                print(f"  - {kind}: {fix['path']}")
        if not res["applied"] and res["fix_count"] > 0:
            print("\nPass --apply to apply deterministic infrastructure fixes.")
        for chk in rep["checks"]:
            tag = chk["status"].upper()
            print(f"[{tag}] {chk['id']}: {chk['summary']}")
            if chk["status"] != "pass" and chk.get("remediation"):
                print(f"       -> {chk['remediation']}")
        return 0 if rep["fail_count"] == 0 else 1

    rep = run_doctor(cfg)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep["fail_count"] == 0 else 1

    print(
        f"rotless doctor: pass={rep['pass_count']}, warn={rep['warn_count']}, fail={rep['fail_count']}"
    )
    for chk in rep["checks"]:
        tag = chk["status"].upper()
        print(f"  [{tag}] {chk['id']}: {chk['summary']}")
        if chk["status"] != "pass" and chk.get("remediation"):
            print(f"         -> {chk['remediation']}")
    return 0 if rep["fail_count"] == 0 else 1


def _cmd_lint(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .lint import fix_lint_issues, run_interactive_lint, run_lint
    from .sync import maybe_auto_sync

    if args.apply and not args.fix:
        print("Error: --apply requires --fix.", file=sys.stderr)
        return 2

    if args.interactive:
        if args.fix or args.apply or args.json or args.format != "text":
            print(
                "Error: --interactive cannot be combined with --fix, --apply, --json, or --format.",
                file=sys.stderr,
            )
            return 2
        if not sys.stdin.isatty():
            print("Error: --interactive requires an interactive TTY.", file=sys.stderr)
            return 2

    fmt = "json" if args.json else args.format
    check_ungrounded = True if args.check_ungrounded else None
    cfg = load_config(args.home)
    if not args.local and not args.no_sync:
        try:
            maybe_auto_sync(cfg, scope="memory", warn=_warn)
        except TimeoutError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.interactive:
        try:
            run_interactive_lint(
                cfg,
                local_only=args.local,
                check_ungrounded=check_ungrounded,
                no_sync=args.no_sync,
                warn=_warn,
            )
        except (ValueError, OSError, CASConflictError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.fix:
        try:
            res = fix_lint_issues(
                cfg,
                local_only=args.local,
                apply=args.apply,
                check_ungrounded=check_ungrounded,
            )
        except (ValueError, OSError, CASConflictError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if (rc := _emit_lint_structured(res["report"], res, fmt)) is not None:
            return rc
        mode_tag = "[applied]" if res["applied"] else "[dry-run]"
        print(f"rotless lint --fix {mode_tag}: fixes={res['fix_count']}")
        for fix in res["fixes"]:
            if fix["kind"] == "permission":
                print(f"  - chmod {fix['from_mode']} -> {fix['to_mode']}: {fix['path']}")
            else:
                reasons = ", ".join(fix["reasons"])
                print(f"  - patch ({reasons}): {fix['path']}")
                if fix.get("diff"):
                    print(fix["diff"].rstrip())
        if not res["applied"] and res["fix_count"] > 0:
            print("\nPass --apply to write deterministic fixes.")
        rep = res["report"]
        print(f"Health: memories={rep['total_memories']}, issues={rep['issue_count']}, healthy={rep['is_healthy']}")
        return 0 if rep["is_healthy"] else 1

    try:
        report = run_lint(cfg, local_only=args.local, check_ungrounded=check_ungrounded)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if (rc := _emit_lint_structured(report, report, fmt)) is not None:
        return rc

    print(
        f"rotless lint: memories={report['total_memories']}, "
        f"issues={report['issue_count']}, healthy={report['is_healthy']}"
    )
    labels = (
        ("stale_notes", "Stale notes"),
        ("stale_verifications", "Stale verifications"),
        ("broken_supersedes", "Broken superseded_by links"),
        ("status_mismatches", "Status mismatches"),
        ("invisible_unicode", "Security: invisible Unicode detected"),
        ("leaked_secrets", "Security: unredacted secrets detected"),
        ("workstation_paths", "Security: workstation paths in project cards"),
        ("drifted_anchors", "Code anchors: drifted or missing targets"),
        ("insecure_permissions", "Security: overly permissive file modes"),
        ("duplicate_candidates", "Potential duplicate memories"),
        ("pinned_warnings", "Warnings: excessive pinned cards"),
        ("low_efficacy_warnings", "Warnings: low-efficacy cards"),
        ("ungrounded_cards", "Warnings: ungrounded cards"),
    )
    for key, label in labels:
        items = report.get(key) or []
        if items:
            print(f"\n[{label}] ({len(items)})")
            for item in items:
                print(f"  - {json.dumps(item, ensure_ascii=False)}")
    return 0 if report["is_healthy"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .vault import verify_card

    cfg = load_config(args.home)
    try:
        res = verify_card(
            cfg,
            args.id,
            stale_after=args.stale_after,
            extend_days=args.extend,
            clear_stale=args.clear_stale,
            verdict=args.verdict,
        )
    except (LookupError, ValueError, OSError, CASConflictError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, LookupError) else 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    eff = res.get("efficacy") or {}
    if args.verdict in ("no_effect", "hurt"):
        print(
            f"Recorded verdict '{args.verdict}' for {res['doc_id']} "
            f"(Markdown untouched; injections={eff.get('injections', 0)}, "
            f"helped={eff.get('helped', 0)}, no_effect={eff.get('no_effect', 0)}, hurt={eff.get('hurt', 0)})"
        )
        return 0
    stale_info = f" (stale_after={res['stale_after']})" if res["stale_after"] else ""
    if args.verdict == "helped":
        print(
            f"Verified {res['doc_id']} at {res['verified_at']}{stale_info} "
            f"[verdict=helped; injections={eff.get('injections', 0)}, "
            f"helped={eff.get('helped', 0)}, no_effect={eff.get('no_effect', 0)}, hurt={eff.get('hurt', 0)}]"
        )
        return 0
    print(f"Verified {res['doc_id']} at {res['verified_at']}{stale_info}")
    return 0


def _cmd_promote(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .vault import promote_card

    cfg = load_config(args.home)
    try:
        res = promote_card(
            cfg,
            args.id,
            keep_global=args.keep_global,
            allow_redacted=args.allow_redacted,
            force=args.force,
            apply=args.apply,
        )
    except (LookupError, ValueError, OSError, CASConflictError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, LookupError) else 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if not res["applied"]:
        print(
            f"[dry-run] Would promote {res['old_doc_id']} -> {res['target_path']} "
            f"(mode={res['mode']}, pass --apply to write)"
        )
        print(res["preview"].rstrip())
        if res.get("old_diff"):
            print("\n" + res["old_diff"].rstrip())
        return 0
    print(f"Promoted {res['old_doc_id']} -> {res['new_doc_id']} ({res['target_path']}, mode={res['mode']})")
    return 0


def _cmd_review(args: argparse.Namespace) -> int:
    import json

    from .review import mark_review_candidate, run_review

    cfg = load_config(args.home)
    if args.mark:
        if args.action is None:
            print("Error: --mark requires --action (approved, ignored, or superseded).", file=sys.stderr)
            return 2
        try:
            res = mark_review_candidate(
                cfg,
                args.mark,
                args.action,
                target_doc_id=args.target,
            )
        except (ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"Marked {res['candidate_hash']} as {res['action']}")
        return 0

    if args.action is not None or args.target:
        print("Error: --action and --target require --mark.", file=sys.stderr)
        return 2

    try:
        return run_review(
            cfg,
            days=args.days,
            limit=args.limit,
            source=args.source,
            project=args.project,
            no_sync=args.no_sync,
            as_json=args.json,
        )
    except (ValueError, TimeoutError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _cmd_handoff(args: argparse.Namespace) -> int:
    from .handoff import run_handoff_list, run_handoff_search, run_handoff_show

    if args.handoff_cmd == "list":
        return run_handoff_list(source=args.source, limit=args.limit, as_json=args.json)
    if args.handoff_cmd == "search":
        return run_handoff_search(args.query, source=args.source, limit=args.limit, as_json=args.json)
    if args.handoff_cmd == "show":
        return run_handoff_show(
            args.session_id,
            source=args.source,
            mode=args.mode,
            tail=args.tail,
            turn_range=args.range,
            max_chars=args.max_chars,
            include_tools=args.include_tools,
            raw_mode=args.raw,
            as_json=args.json,
        )
    return 2


def _cmd_show(args: argparse.Namespace) -> int:
    from .fs_atomic import check_confined_path
    from .store import connect_ro, resolve_document
    from .text_utils import normalize_aliases, parse_frontmatter, parse_json_str_list

    cfg = load_config(args.home)
    conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
    if conn is None:
        print(f"Not found: {args.id}", file=sys.stderr)
        return 1
    try:
        row = resolve_document(conn, args.id)
        if row is None:
            print(f"Not found: {args.id}", file=sys.stderr)
            return 1
        row_keys = set(row.keys())
        aliases = normalize_aliases(parse_json_str_list(row["aliases"])) if "aliases" in row_keys else []
        p = Path(str(row["path"]))
        scope = str(row["scope"])
        if scope == "memory" and p.exists():
            origin = str(row["origin"] or "global")
            proj_root = str(row["project_root"] or "").strip()
            allowed_root = Path(proj_root) if (origin == "project" and proj_root) else cfg.memories_dir
            try:
                check_confined_path(p, allowed_root)
            except OSError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            if p.is_file():
                raw = p.read_text(encoding="utf-8")
                meta, _ = parse_frontmatter(raw)
                if "aliases" in meta:
                    aliases = normalize_aliases(meta.get("aliases"))
                print(raw.rstrip())
                if aliases:
                    print(f"\nAliases: {', '.join(aliases)}")
                return 0
        if scope == "reference":
            if p.is_symlink():
                print(f"Error: Refusing symlink target: {p}", file=sys.stderr)
                return 2
            col = cfg.collections.get(str(row["source"] or ""))
            if col is None:
                print(f"Error: Reference collection '{row['source']}' is not configured.", file=sys.stderr)
                return 2
            if p.exists():
                try:
                    check_confined_path(p, col.path)
                except OSError as exc:
                    print(f"Error: {exc}", file=sys.stderr)
                    return 2
                if p.is_file() and p.stat().st_size <= col.max_bytes:
                    raw = p.read_text(encoding="utf-8", errors="replace")
                    print(raw.rstrip())
                    if aliases:
                        print(f"\nAliases: {', '.join(aliases)}")
                    return 0
        chunks = conn.execute(
            "SELECT raw_text FROM chunks WHERE doc_id = ? ORDER BY chunk_idx ASC",
            (row["doc_id"],),
        ).fetchall()
        print(f"# {row['title']} ({row['doc_id']})")
        if aliases:
            print(f"Aliases: {', '.join(aliases)}")
        print("")
        print("\n---\n".join(str(c["raw_text"]) for c in chunks))
        return 0
    finally:
        conn.close()


def _cmd_ls(args: argparse.Namespace) -> int:
    import json

    from .store import connect_ro, list_registered_projects, search_by_tags
    from .text_utils import normalize_tags

    if args.include_archived and not args.protected_sessions:
        print("Error: --include-archived requires --protected-sessions.", file=sys.stderr)
        return 2

    cfg = load_config(args.home)
    collection = (args.collection or "").strip() or None
    if args.protected_sessions:
        if collection is not None:
            print("Error: --collection cannot be combined with --protected-sessions.", file=sys.stderr)
            return 2
        from .sources import collect_protected_sessions_detail

        conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
        try:
            trusted = list_registered_projects(conn, trusted_only=True) if conn else []
        finally:
            if conn is not None:
                conn.close()
        items = collect_protected_sessions_detail(cfg, trusted, include_archived=args.include_archived)
        if args.json:
            print(
                json.dumps(
                    {
                        "include_archived": args.include_archived,
                        "count": len(items),
                        "protected_sessions": items,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        for item in items:
            print(item["source_session"])
        return 0

    if collection is not None and args.scope in ("memory", "session"):
        print(f"Error: --collection '{collection}' cannot be combined with --scope {args.scope}.", file=sys.stderr)
        return 2
    effective_scope = "reference" if collection is not None else args.scope

    req_tags = normalize_tags(args.tags or "")
    conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
    try:
        hits = (
            search_by_tags(
                conn,
                effective_scope,
                req_tags,
                limit=args.limit,
                collection=collection,
                included_collections=cfg.included_collection_names,
            )
            if conn
            else []
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        if conn:
            conn.close()
    if args.json:
        print(json.dumps({"total": len(hits), "items": hits}, ensure_ascii=False, indent=2))
        return 0
    for h in hits:
        print(f"{h['doc_id']} | [{','.join(h['tags'])}] | {h['title']}")
    print(f"Shown: {len(hits)}")
    return 0


def _cmd_rm(args: argparse.Namespace) -> int:
    from .vault import delete_card

    cfg = load_config(args.home)
    try:
        res = delete_card(cfg, args.id)
        print(f"Deleted {res['deleted']} ({Path(res['path']).name})")
        return 0
    except (LookupError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, LookupError) else 2


def _cmd_edit(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .vault import edit_card

    cfg = load_config(args.home)
    content = sys.stdin.read() if args.content == "-" else args.content
    try:
        res = edit_card(
            cfg,
            args.id,
            title=args.title,
            content=content,
            tags=args.tags,
            add_tags=args.add_tag,
            remove_tags=args.remove_tag,
            aliases=args.aliases,
            add_aliases=args.add_alias,
            remove_aliases=args.remove_alias,
            card_type=args.type,
            priority=args.priority,
            anchors=args.anchors,
            add_anchors=args.add_anchor,
            remove_anchors=args.remove_anchor,
            stale_after=args.stale_after,
            clear_stale=args.clear_stale,
            verify=args.verify,
            allow_redacted=args.allow_redacted,
        )
    except (LookupError, ValueError, OSError, CASConflictError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, LookupError) else 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if not res["changed"]:
        print(f"Unchanged: {res['doc_id']}")
        return 0
    print(f"Edited {res['doc_id']} -> {res['path']}")
    if res.get("needs_verify"):
        print(
            f"Note: verified_at kept unchanged; run 'rotless verify {res['card_id']}' to re-verify.",
            file=sys.stderr,
        )
    return 0


def _cmd_archive(args: argparse.Namespace) -> int:
    import json

    from .fs_atomic import CASConflictError
    from .vault import archive_card

    cfg = load_config(args.home)
    try:
        res = archive_card(cfg, args.id, unarchive=args.unarchive)
    except (LookupError, ValueError, OSError, CASConflictError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1 if isinstance(exc, LookupError) else 2

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    verb = "Unarchived" if args.unarchive else "Archived"
    suffix = " (unchanged)" if not res["changed"] else ""
    print(f"{verb} {res['doc_id']} -> status={res['status']}{suffix}")
    if res.get("needs_verify"):
        print(
            f"Note: verified_at kept unchanged; run 'rotless verify {res['card_id']}' to re-verify.",
            file=sys.stderr,
        )
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    import json
    import sqlite3

    from .fs_atomic import find_git_context
    from .integrations import build_adapters
    from .lint import run_lint
    from .store import (
        connect_ro,
        get_embedding_coverage,
        get_sync_meta,
        is_project_trusted,
        list_registered_projects,
    )

    cfg = load_config(args.home)
    db_size_mb = round(cfg.db_path.stat().st_size / (1024 * 1024), 3) if cfg.db_path.is_file() else 0.0
    counts: dict[str, int] = {"memory": 0, "session": 0}
    last_sync: dict[str, str] = {"memory": "never", "session": "never"}
    ref_count = 0
    ref_last_sync = "never"
    embedded_chunks, eligible_chunks = 0, 0
    trusted_projs: list[dict[str, Any]] = []
    cur_trusted = False
    git_ctx = find_git_context()

    conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
    if conn is not None:
        try:
            for sc in ("memory", "session"):
                counts[sc] = int(conn.execute("SELECT COUNT(*) FROM documents WHERE scope = ?", (sc,)).fetchone()[0])
                last_sync[sc] = get_sync_meta(conn, f"last_sync:{sc}") or "never"
            ref_count = int(conn.execute("SELECT COUNT(*) FROM documents WHERE scope = 'reference'").fetchone()[0])
            ref_last_sync = get_sync_meta(conn, "last_sync:reference") or "never"
            if cfg.retrieval.mode == "hybrid":
                try:
                    embedded_chunks, eligible_chunks = get_embedding_coverage(
                        conn,
                        cfg.retrieval.embedding.model,
                        cfg.retrieval.scopes,
                    )
                except sqlite3.Error:
                    embedded_chunks, eligible_chunks = 0, 0
            trusted_projs = list_registered_projects(conn, trusted_only=True)
            if git_ctx is not None:
                cur_trusted = is_project_trusted(conn, git_ctx[0])
        finally:
            conn.close()

    if cfg.collections or ref_count > 0:
        counts["reference"] = ref_count
        last_sync["reference"] = ref_last_sync

    lint_report = run_lint(cfg)
    agents_status = {a.name: a.plan_install().status for a in build_adapters()}
    payload: dict[str, Any] = {
        "version": __version__,
        "data_dir": str(cfg.data_dir),
        "memories_dir": str(cfg.memories_dir),
        "db_path": str(cfg.db_path),
        "db_size_mb": db_size_mb,
        "counts": counts,
        "last_sync": last_sync,
        "trusted_projects": len(trusted_projs),
        "current_repo": git_ctx[2] if git_ctx else None,
        "current_repo_trusted": cur_trusted,
        "lint_healthy": lint_report["is_healthy"],
        "lint_issues": lint_report["issue_count"],
        "agents": agents_status,
    }
    if cfg.retrieval.mode == "hybrid":
        payload["embedding"] = {
            "model": cfg.retrieval.embedding.model,
            "embedded_chunks": embedded_chunks,
            "eligible_chunks": eligible_chunks,
        }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(f"rotless v{__version__} | data={cfg.data_dir} | db={db_size_mb:.2f} MB")
    if cfg.is_custom_memories_dir:
        print(f"  vault    : {cfg.memories_dir}")
    print(f"  memories : {counts['memory']} (last_sync={last_sync['memory']})")
    print(f"  sessions : {counts['session']} (last_sync={last_sync['session']})")
    if "reference" in counts:
        print(f"  reference: {counts['reference']} (last_sync={last_sync['reference']})")
    if cfg.retrieval.mode == "hybrid":
        print(f"  embedding: {embedded_chunks}/{eligible_chunks} chunks (model={cfg.retrieval.embedding.model})")
    print(f"  trusted  : {len(trusted_projs)} repo(s)")
    if git_ctx:
        print(f"  cwd repo : {git_ctx[2]} (trusted={cur_trusted})")
    print(f"  lint     : healthy={lint_report['is_healthy']} (issues={lint_report['issue_count']})")
    agent_line = ", ".join(f"{k}={v}" for k, v in agents_status.items())
    print(f"  agents   : {agent_line}")
    return 0


_PRIORITY_CHOICES = ("pinned", "high", "normal", "low")


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "Command groups:\n"
        "  Core:             init, review, add (create), search, handoff, status (stats)\n"
        "  Hygiene & Trust:  lint, doctor, verify, edit, archive, supersede, promote, trust, untrust, show (get), ls (list), rm (delete)\n"
        "  Hook & Indexing:  warmup, sync, import, export, mcp"
    )
    p = argparse.ArgumentParser(
        prog="rotless",
        description="Zero-key, anti-rot local memory and cross-agent handoff CLI.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"rotless {__version__}")
    p.add_argument("--home", default="", help="Override ROTLESS_HOME directory.")
    sub = p.add_subparsers(dest="cmd", required=True)

    # Core
    s_init = sub.add_parser("init", help="Initialize rotless and install Tier 1 agent hooks/skills.")
    s_init.add_argument("--agents", default="", help="Comma-separated agent list (claude,codex,antigravity,cursor).")
    s_init.add_argument("--bin-path", default=None, help="Explicit rotless executable path for generated hooks.")
    s_init.add_argument("--dry-run", action="store_true")
    s_init.add_argument("--uninstall", action="store_true")
    s_init.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt.")
    s_init.add_argument("--no-scan", action="store_true", help="Skip Day-0 local session discovery scan.")
    s_init.add_argument("--json", action="store_true")
    s_init.set_defaults(func=_cmd_init)

    s_rev = sub.add_parser("review", help="30-second memory inbox over recent agent sessions.")
    s_rev.add_argument("--days", type=int, default=None)
    s_rev.add_argument("-l", "--limit", type=int, default=None)
    s_rev.add_argument("--source", default="", help="Filter candidates by agent source.")
    s_rev.add_argument(
        "--project",
        nargs="?",
        const="",
        default=None,
        help="Filter sessions to current git repo (or explicit repo path/name).",
    )
    s_rev.add_argument("--mark", default="", help="Mark a candidate hash non-interactively.")
    s_rev.add_argument(
        "--action",
        choices=["approved", "ignored", "superseded"],
        default=None,
        help="Decision recorded by --mark.",
    )
    s_rev.add_argument("--target", default="", help="Optional target doc_id when using --mark.")
    s_rev.add_argument("--no-sync", action="store_true")
    s_rev.add_argument("--json", action="store_true")
    s_rev.set_defaults(func=_cmd_review)

    s_add = sub.add_parser("add", aliases=["create"], help="Add a verified memory card to global or --local vault.")
    s_add.add_argument("content", help="Markdown content or '-' for stdin.")
    s_add.add_argument("--tags", default="")
    s_add.add_argument("--aliases", default="", help="Comma-separated search aliases (indexed with tag weight).")
    s_add.add_argument("--title", default="")
    s_add.add_argument("--type", default="learning")
    s_add.add_argument("--priority", choices=_PRIORITY_CHOICES, default="normal")
    s_add.add_argument("--anchors", default="", help="Comma-separated repo-relative path[::symbol] anchors.")
    s_add.add_argument("--local", action="store_true", help="Write into <repo>/.rotless/memories/ (fail-closed).")
    s_add.add_argument("--allow-redacted", action="store_true", help="Redact secrets instead of failing with --local.")
    s_add.add_argument("--no-project-tag", action="store_true")
    s_add.add_argument("--source-session", default="")
    s_add.add_argument("--source-ref", default="")
    s_add.add_argument("--from-candidate", default="", help="Review candidate hash to mark approved on save.")
    s_add.add_argument("--stale-after", default="")
    s_add.add_argument("--verified", action="store_true")
    s_add.add_argument("--force", action="store_true", help="Bypass pre-create duplicate guard.")
    s_add.add_argument("--json", action="store_true")
    s_add.set_defaults(func=_cmd_add)

    s_search = sub.add_parser("search", help="Search memories, sessions, and collections via local FTS5 + anti-rot demotion.")
    s_search.add_argument("query_pos", nargs="?", default="", help="Search query string.")
    s_search.add_argument("-q", "--query", default="", help="Alias for positional search query.")
    s_search.add_argument("--scope", choices=["memory", "session", "reference", "all"], default="all")
    s_search.add_argument("--collection", default="", help="Restrict search to a configured reference collection name.")
    s_search.add_argument("--tags", default="")
    s_search.add_argument("--type", default="", help="Filter by card type (e.g. pitfall, rule) or session source.")
    s_search.add_argument(
        "--status",
        choices=["stable", "superseded", "deprecated", "archived"],
        default="",
        help="Filter by document status.",
    )
    s_search.add_argument(
        "--origin",
        choices=["local", "project", "global"],
        default="",
        help="Filter by origin (local/project or global).",
    )
    s_search.add_argument("--since", default="", help="Filter updated_at >= relative (7d/24h/2w) or ISO date.")
    s_search.add_argument("-l", "--limit", type=int, default=10)
    s_search.add_argument("--expand", action="store_true")
    s_search.add_argument("--all-chunks", action="store_true", help="Show all matching chunks instead of collapsing per doc.")
    s_search.add_argument("--no-sync", action="store_true")
    s_search.add_argument("--no-hybrid", action="store_true", help="Force offline FTS5 search even when hybrid retrieval is enabled.")
    rerank_grp = s_search.add_mutually_exclusive_group()
    rerank_grp.add_argument(
        "--rerank",
        dest="rerank_override",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable rerank for this query (requires configured [retrieval.rerank]).",
    )
    rerank_grp.add_argument(
        "--no-rerank",
        dest="rerank_override",
        action="store_false",
        default=argparse.SUPPRESS,
        help="Disable rerank for this query even if [retrieval.rerank].enabled is true.",
    )
    s_search.add_argument("--raw-output", action="store_true")
    s_search.add_argument("--json", action="store_true")
    s_search.set_defaults(func=_cmd_search, rerank_override=None)

    s_ho = sub.add_parser("handoff", help="Read-only cross-agent session list, search, and show.")
    ho_sub = s_ho.add_subparsers(dest="handoff_cmd", required=True)
    ho_src_choices = ["all", "hermes", "antigravity", "antigravity-cli", "claude-code", "openclaw", "opencode", "codex"]

    ho_list = ho_sub.add_parser("list", help="List recent sessions across coding agents.")
    ho_list.add_argument("--source", choices=ho_src_choices, default="all")
    ho_list.add_argument("-l", "--limit", type=int, default=20)
    ho_list.add_argument("--json", action="store_true")

    ho_search = ho_sub.add_parser("search", help="Search sessions by keyword.")
    ho_search.add_argument("query")
    ho_search.add_argument("--source", choices=ho_src_choices, default="all")
    ho_search.add_argument("-l", "--limit", type=int, default=20)
    ho_search.add_argument("--json", action="store_true")

    ho_show = ho_sub.add_parser("show", help="Render a session summary or turn range.")
    ho_show.add_argument("session_id")
    ho_show.add_argument("--source", choices=ho_src_choices, default="all")
    ho_show.add_argument("--mode", choices=["auto", "full", "summary"], default="auto")
    ho_show.add_argument("--tail", type=int, default=8)
    ho_show.add_argument("--range", default="")
    ho_show.add_argument("--max-chars", type=int, default=12000)
    ho_show.add_argument("--include-tools", action="store_true")
    ho_show.add_argument("--raw", action="store_true", help="Disable secret redaction in output.")
    ho_show.add_argument("--json", action="store_true")
    s_ho.set_defaults(func=_cmd_handoff)

    s_status = sub.add_parser("status", aliases=["stats"], help="Show vault, trust, lint, and agent integration status.")
    s_status.add_argument("--json", action="store_true")
    s_status.set_defaults(func=_cmd_status)

    # Hygiene & Trust
    s_lint = sub.add_parser(
        "lint",
        help="Audit staleness, drifted anchors, leaked secrets, project paths, Unicode security, efficacy, and permissions.",
    )
    s_lint.add_argument("--local", action="store_true", help="Audit only current repository .rotless/memories/.")
    s_lint.add_argument("--fix", action="store_true", help="Preview deterministic fixes (pass --apply to write).")
    s_lint.add_argument("--apply", action="store_true", help="Apply fixes planned by --fix atomically.")
    s_lint.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Interactively triage stale, drifted, duplicate, and low-efficacy findings via CAS.",
    )
    s_lint.add_argument(
        "--check-ungrounded",
        action="store_true",
        help="Emit advisory warnings for active cards lacking source_session, source_ref, and anchors.",
    )
    s_lint.add_argument("--no-sync", action="store_true")
    s_lint.add_argument("--format", choices=["text", "json", "github"], default="text")
    s_lint.add_argument("--json", action="store_true")
    s_lint.set_defaults(func=_cmd_lint)

    s_doc = sub.add_parser(
        "doctor",
        help="Run read-only diagnostics on config, permissions, SQLite/FTS5, projects, and agent hooks.",
    )
    s_doc.add_argument("--fix", action="store_true", help="Preview deterministic infrastructure fixes (pass --apply to write).")
    s_doc.add_argument("--apply", action="store_true", help="Apply fixes planned by --fix.")
    s_doc.add_argument("--json", action="store_true")
    s_doc.set_defaults(func=_cmd_doctor)

    s_ver = sub.add_parser("verify", help="Refresh verified_at timestamp on a memory card via CAS and/or record efficacy verdict.")
    s_ver.add_argument("id")
    s_ver.add_argument("--stale-after", default="", help="Set new future YYYY-MM-DD or RFC3339 stale_after.")
    s_ver.add_argument("--extend", type=int, default=None, help="Extend stale_after N days from today.")
    s_ver.add_argument("--clear-stale", action="store_true", help="Remove stale_after from the card.")
    s_ver.add_argument(
        "--verdict",
        choices=["helped", "no_effect", "hurt"],
        default=None,
        help="Record local-only efficacy verdict ('helped' refreshes verified_at; 'no_effect'/'hurt' updates SQLite only).",
    )
    s_ver.add_argument("--json", action="store_true")
    s_ver.set_defaults(func=_cmd_verify)

    s_sup = sub.add_parser("supersede", help="Mark an older card superseded by an existing ID or new content.")
    s_sup.add_argument("old_id")
    s_sup.add_argument("new_content", nargs="?", default=None, help="Optional inline replacement text (or '-').")
    s_sup.add_argument("--by", default="", help="Existing replacement card id/prefix.")
    s_sup.add_argument("--tags", default="")
    s_sup.add_argument("--title", default="")
    s_sup.add_argument("--from-candidate", default="", help="Review candidate hash to mark superseded on --apply.")
    s_sup.add_argument("--apply", action="store_true", help="Apply atomic CAS update (default is dry-run diff).")
    s_sup.add_argument("--json", action="store_true")
    s_sup.set_defaults(func=_cmd_supersede)

    s_prom = sub.add_parser("promote", help="Graduate a global card into <repo>/.rotless/memories/ (dry-run by default).")
    s_prom.add_argument("id")
    s_prom.add_argument("--keep-global", action="store_true", help="Keep global card and mark it superseded.")
    s_prom.add_argument("--allow-redacted", action="store_true", help="Allow redacting secrets/paths instead of blocking.")
    s_prom.add_argument("--force", action="store_true", help="Overwrite if target project file already exists.")
    s_prom.add_argument("--apply", action="store_true", help="Apply promotion to disk (default is dry-run).")
    s_prom.add_argument("--json", action="store_true")
    s_prom.set_defaults(func=_cmd_promote)

    s_trust = sub.add_parser("trust", help="Explicitly trust a repository's .rotless/memories/ directory.")
    s_trust.add_argument("path", nargs="?", default="")
    s_trust.add_argument("--list", action="store_true")
    s_trust.add_argument("--json", action="store_true")
    s_trust.set_defaults(func=_cmd_trust)

    s_untrust = sub.add_parser("untrust", help="Revoke trust for a repository's .rotless/memories/ directory.")
    s_untrust.add_argument("path", nargs="?", default="")
    s_untrust.add_argument("--json", action="store_true")
    s_untrust.set_defaults(func=_cmd_untrust)

    s_show = sub.add_parser("show", aliases=["get"], help="Print full card or session document by ID or prefix.")
    s_show.add_argument("id")
    s_show.set_defaults(func=_cmd_show)

    s_ls = sub.add_parser("ls", aliases=["list"], help="List indexed memories, sessions, or reference docs by scope/tags.")
    s_ls.add_argument("--scope", choices=["memory", "session", "reference", "all"], default="memory")
    s_ls.add_argument("--collection", default="", help="Filter reference documents by collection name.")
    s_ls.add_argument("--tags", default="")
    s_ls.add_argument("-l", "--limit", type=int, default=20)
    s_ls.add_argument(
        "--protected-sessions",
        action="store_true",
        help="List source_session IDs referenced by active memory cards on disk.",
    )
    s_ls.add_argument(
        "--include-archived",
        action="store_true",
        help="Include superseded/deprecated/archived cards (only with --protected-sessions).",
    )
    s_ls.add_argument("--json", action="store_true")
    s_ls.set_defaults(func=_cmd_ls)

    s_rm = sub.add_parser("rm", aliases=["delete"], help="Delete a memory card and clean its SQLite index rows.")
    s_rm.add_argument("id")
    s_rm.set_defaults(func=_cmd_rm)

    s_edit = sub.add_parser("edit", help="Edit a memory card via $EDITOR or non-interactive field flags.")
    s_edit.add_argument("id")
    s_edit.add_argument("--title", default=None)
    s_edit.add_argument("--content", default=None, help="Replacement body text or '-' for stdin.")
    s_edit.add_argument("--tags", default=None)
    s_edit.add_argument("--add-tag", default=None)
    s_edit.add_argument("--remove-tag", default=None)
    s_edit.add_argument("--aliases", default=None)
    s_edit.add_argument("--add-alias", default=None)
    s_edit.add_argument("--remove-alias", default=None)
    s_edit.add_argument("--type", default=None)
    s_edit.add_argument("--priority", choices=_PRIORITY_CHOICES, default=None)
    s_edit.add_argument("--anchors", default=None)
    s_edit.add_argument("--add-anchor", default=None)
    s_edit.add_argument("--remove-anchor", default=None)
    s_edit.add_argument("--stale-after", default=None)
    s_edit.add_argument("--clear-stale", action="store_true")
    s_edit.add_argument("--verify", action="store_true", help="Refresh verified_at timestamp on save.")
    s_edit.add_argument("--allow-redacted", action="store_true")
    s_edit.add_argument("--json", action="store_true")
    s_edit.set_defaults(func=_cmd_edit)

    s_arch = sub.add_parser("archive", help="Archive (or --unarchive) a memory card cleanly via CAS.")
    s_arch.add_argument("id")
    s_arch.add_argument("--unarchive", action="store_true", help="Restore an archived card back to stable.")
    s_arch.add_argument("--json", action="store_true")
    s_arch.set_defaults(func=_cmd_archive)

    # Agent Hook & Indexing
    s_warm = sub.add_parser("warmup", help="Fast-path SessionStart context warmup (hook & human preview).")
    s_warm.add_argument("--cwd", default=None)
    s_warm.add_argument("--budget", type=int, default=None)
    s_warm.add_argument("--format", choices=["text", "claude-hook", "codex-hook", "agy-hook"], default="text")
    s_warm.add_argument(
        "--git-diff",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Boost cards anchored to modified git files in trusted repos.",
    )
    s_warm.add_argument("--explain", action="store_true")
    s_warm.add_argument(
        "--nudge-only",
        action="store_true",
        help="Skip card injection and emit only the cooldown-gated hygiene nudge.",
    )
    s_warm.set_defaults(func=_cmd_warmup)

    s_sync = sub.add_parser("sync", help="Incrementally index global/trusted memories, sessions, and collections.")
    s_sync.add_argument("--scope", choices=["memory", "session", "reference", "all"], default="all")
    s_sync.add_argument("--collection", default="", help="Sync only a specific configured reference collection.")
    s_sync.add_argument("--no-embed", action="store_true", help="Skip embedding computation during sync.")
    s_sync.add_argument("--dry-run", action="store_true")
    s_sync.add_argument("--force", action="store_true")
    s_sync.add_argument("--json", action="store_true")
    s_sync.set_defaults(func=_cmd_sync)

    s_imp = sub.add_parser("import", help="Import CLAUDE.md/AGENTS.md/.cursorrules into memory cards (dry-run by default).")
    s_imp.add_argument("file", help="Path to Markdown/MDC rule file.")
    s_imp.add_argument("--split-level", type=int, choices=[2, 3], default=2)
    imp_origin = s_imp.add_mutually_exclusive_group()
    imp_origin.add_argument("--local", action="store_true", help="Import into <repo>/.rotless/memories/.")
    imp_origin.add_argument("--global", dest="global_vault", action="store_true", help="Import into global vault.")
    s_imp.add_argument("--tags", default="")
    s_imp.add_argument("--type", default="rule")
    s_imp.add_argument("--priority", choices=_PRIORITY_CHOICES, default="normal")
    s_imp.add_argument("--verified", action="store_true")
    s_imp.add_argument("--force", action="store_true", help="Import even if similar active card exists.")
    s_imp.add_argument("--allow-redacted", action="store_true", help="Redact secrets/paths instead of blocking local import.")
    s_imp.add_argument("--apply", action="store_true", help="Write imported cards to disk and SQLite.")
    s_imp.add_argument("--json", action="store_true")
    s_imp.set_defaults(func=_cmd_import)

    s_exp = sub.add_parser("export", help="Export active safe cards into fenced Markdown for AGENTS.md/CLAUDE.md.")
    s_exp.add_argument("--format", choices=["agents-md", "claude-md", "markdown"], default="agents-md")
    s_exp.add_argument("-o", "--output", default=None, help="Output file path (default: stdout).")
    exp_mode = s_exp.add_mutually_exclusive_group()
    exp_mode.add_argument("--append", action="store_true", help="Append fenced block to existing unfenced file.")
    exp_mode.add_argument("--replace", action="store_true", help="Overwrite existing file with fenced export.")
    s_exp.add_argument("--verified-only", action="store_true")
    s_exp.add_argument("--include-global", action="store_true")
    s_exp.add_argument("--max-chars", type=int, default=None)
    s_exp.add_argument("--json", action="store_true")
    s_exp.set_defaults(func=_cmd_export)

    s_mcp = sub.add_parser("mcp", help="Run zero-dependency stdio MCP server (or --print-config).")
    s_mcp.add_argument("--read-only", action="store_true", help="Expose only the 5 read-only MCP tools.")
    s_mcp.add_argument("--cwd", default=None, help="Default working directory for MCP tool calls.")
    s_mcp.add_argument("--print-config", action="store_true", help="Print copy-pasteable mcpServers JSON.")
    s_mcp.set_defaults(func=_cmd_mcp)

    return p


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
