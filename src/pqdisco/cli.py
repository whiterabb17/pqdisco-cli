"""pqdisco CLI."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import yaml

from pqdisco import __version__, proc
from pqdisco.export_cbom import export_cbom
from pqdisco.export_report import export_reports
from pqdisco.merge import discover_customer_ids, merge_dir, write_jsonl
from pqdisco import plugins
from pqdisco.paths import WORKSPACE_ENV, collectors_dir, rules_dir, workspace_root
from pqdisco.run_collectors import collect_host, load_profile, write_self_test_findings
from pqdisco.score import load_rules, score_findings


def _require_authorization(profile: dict, *, for_active_probe: bool = False) -> int | None:
    """Return exit code if authorization blocks the run; else None."""
    auth = profile.get("authorization") or {}
    # Legacy targets.yaml without authorization block: allow host collect, block active probe/all
    if "authorization" not in profile and not for_active_probe:
        return None
    if auth.get("confirmed") is True:
        return None
    if for_active_probe or "authorization" in profile:
        print(
            "Refusing to run: set authorization.confirmed: true in the customer profile "
            "after written authorization is obtained."
        )
        return 2
    return None


def _print_auth_checklist() -> None:
    print("")
    print("Authorization checklist (before probe / engage / all):")
    print("  [ ] Written authorization obtained (SoW / change ticket)")
    print("  [ ] Set authorization.ticket in the customer profile")
    print("  [ ] Set authorization.confirmed: true  (required — scans refuse otherwise)")
    print("")


def _customer_filename_id(profile: dict, *, default: str | None = None) -> str | None:
    """Path-safe customer id for out/raw filenames (collapses reserved ``__``)."""
    from pqdisco.run_manifest import coerce_path_id

    raw = (profile.get("customer") or {}).get("id") or profile.get("profile_name")
    if not raw:
        return default
    return coerce_path_id(str(raw), field="customer_id", default=default or "customer")


def _print_doctor_summary_hint(profile_hint: str | None = None) -> None:
    from pqdisco.doctor import format_report, run_doctor

    profile = Path(profile_hint) if profile_hint else None
    report = run_doctor(profile)
    lines = format_report(report).splitlines()
    for line in lines:
        if line.startswith("Summary:") or line.startswith("Collectors ready:") or line.startswith(
            "External tools ready:"
        ) or line.startswith("Status:"):
            print(line)
    if not report.healthy:
        print("Hint: run `pqdisco doctor --fix` (or fix [FAIL] items) before production engage.")


def cmd_init(args: argparse.Namespace) -> int:
    # init creates a workspace where it is run (or at $PQDISCO_HOME), unlike lookups that fall back
    # to the user data dir when the cwd is not a workspace.
    from pqdisco.profile_create import ensure_workspace

    env_home = os.environ.get(WORKSPACE_ENV, "").strip()
    root = Path(env_home).expanduser() if env_home else Path.cwd()
    before_targets = (root / "targets.yaml").exists()
    before_examples = {
        name: (root / "profiles" / name).exists()
        for name in ("customer_profile.example.yaml", "acme-corp.example.yaml")
    }
    ensure_workspace(root, copy_examples=True)
    if not before_targets and (root / "targets.yaml").exists():
        print(f"Created {root / 'targets.yaml'} from targets.example.yaml — edit before scanning.")
    else:
        print(f"{root / 'targets.yaml'} already exists or example missing.")
    for name, existed in before_examples.items():
        dest = root / "profiles" / name
        if not existed and dest.exists():
            print(f"Created {dest} — or run `pqdisco create <id>` for a real client profile.")
    print(f"Workspace: {root}  (set {WORKSPACE_ENV} to use it from any directory)")
    print(f"Rules: {rules_dir()}")
    _print_auth_checklist()
    if getattr(args, "doctor", False):
        print("Doctor summary (quick):")
        _print_doctor_summary_hint(getattr(args, "profile", None))
    else:
        print("Tip: `pqdisco doctor` — add `--doctor` to init for a one-line health summary.")
    print("Ready. Create a client: pqdisco create <customer-id>")
    print("       Then engage:   pqdisco engage --profile profiles/<customer-id>.yaml")
    return 0


def cmd_create(args: argparse.Namespace) -> int:
    """Create profiles/<id>.yaml interactively or from flags (UI/scripts)."""
    from pqdisco.profile_create import create_from_args

    interactive = None
    if getattr(args, "yes", False) or getattr(args, "non_interactive", False):
        interactive = False
    try:
        dest = create_from_args(
            customer_id=args.customer_id,
            name=args.name,
            engagement=args.engagement,
            ticket=args.ticket,
            notes=args.notes,
            confirmed=bool(args.confirmed),
            contact_executive=args.contact_executive,
            contact_technical=args.contact_technical,
            device_specs=list(args.device or []),
            force=bool(args.force),
            non_interactive=bool(args.non_interactive or args.yes),
            interactive=interactive,
            root=Path(args.dir).expanduser() if args.dir else None,
            init_workspace=not bool(args.no_init),
        )
    except FileExistsError as exc:
        print(str(exc))
        print("Hint: pass --force to overwrite, or choose another id.")
        return 1
    except ValueError as exc:
        print(f"create failed: {exc}")
        return 2

    print(f"Created {dest}")
    print("Next:")
    print(f"  1. Review devices[] and authorization in {dest}")
    print("  2. Set authorization.confirmed: true after written authorization")
    print(f"  3. pqdisco engage --profile {dest.as_posix()}")
    if not args.confirmed:
        _print_auth_checklist()
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from pqdisco.doctor import (
        apply_fixes,
        clear_optional_imports,
        doctor_exit_code,
        format_fix_results,
        format_report,
        plan_fixes,
        prompt_autofix,
        run_doctor,
    )

    profile = Path(args.profile) if args.profile else None
    if args.fix and args.no_fix:
        print("Use only one of --fix / --no-fix", file=sys.stderr)
        return 2

    report = run_doctor(profile)
    print(format_report(report))

    actions = plan_fixes(report)
    if not actions:
        return doctor_exit_code(report)

    if args.fix:
        do_fix = True
    elif args.no_fix:
        do_fix = False
    else:
        do_fix = prompt_autofix(actions)
        if not do_fix and not sys.stdin.isatty():
            print(
                "\nAuto-fixable issues found. "
                "Re-run interactively to be prompted, or use --fix / --no-fix."
            )
            return doctor_exit_code(report)

    if not do_fix:
        if not args.no_fix:
            print("\nSkipped auto-fix. Re-run with --fix to apply automatically.")
        return doctor_exit_code(report)

    print("")
    results = apply_fixes(actions, progress=lambda msg: print(msg, flush=True))
    print(format_fix_results(results))

    clear_optional_imports()

    print("")
    print("Re-check after auto-fix:")
    report = run_doctor(profile)
    print(format_report(report))
    return doctor_exit_code(report)


def _agent_hosts_gate(profile: dict, out_base: Path, args: argparse.Namespace) -> int | None:
    """Return exit code 2 when agent hosts lack ingested packs for this run."""
    if getattr(args, "self_test", False):
        return None
    from pqdisco.agent_ops import format_missing_agent_hosts_message
    from pqdisco.run_manifest import resolve_engagement_run_id

    cust = (profile.get("customer") or {}).get("id") or profile.get("profile_name") or ""
    try:
        run_id = resolve_engagement_run_id(out_base, str(cust), getattr(args, "run_id", None))
    except ValueError as exc:
        print(f"Invalid --run-id: {exc}")
        return 2
    setattr(args, "run_id", run_id)
    msg = format_missing_agent_hosts_message(profile, out_base, run_id)
    if not msg:
        return None
    if getattr(args, "allow_missing_agents", False):
        print(msg.replace("FAIL:", "Warning:", 1))
        return None
    print(msg)
    return 2


def cmd_collect(args: argparse.Namespace) -> int:
    profile = load_profile(Path(args.profile))
    from pqdisco.remote_collect import _devices_for_remote

    remote = bool(_devices_for_remote(profile))
    # Remote WinRM/SSH collection, or any profile declaring an authorization block, needs confirmation
    if not getattr(args, "self_test", False) and ("authorization" in profile or remote):
        blocked = _require_authorization(profile, for_active_probe=True)
        if blocked is not None:
            return blocked
    out_dir = Path(profile.get("output_dir") or args.out or "out")
    if not out_dir.is_absolute():
        out_dir = workspace_root() / out_dir
    agent_rc = _agent_hosts_gate(profile, out_dir, args)
    if agent_rc is not None:
        return agent_rc
    cust = _customer_filename_id(profile)
    if getattr(args, "self_test", False):
        paths = write_self_test_findings(out_dir / "raw", customer_id=cust)
        print("Self-test collection (synthetic findings, no host probes):")
        for p in paths:
            print(f"  {p}")
        return 0
    paths = collect_host(profile, out_dir)
    # Always also run vendor fingerprint from profile (devices[] → vendors)
    vendor_script = collectors_dir() / "vendor" / "fingerprint_vendors.py"
    vendor_name = f"vendors_{cust}.jsonl" if cust else "vendors.jsonl"
    vendor_out = out_dir / "raw" / vendor_name
    rc = 0
    if vendor_script.exists():
        from pqdisco.storage import materialize_plaintext

        with materialize_plaintext(Path(args.profile).resolve()) as prof:
            vendor_proc = proc.run(
                [
                    sys.executable,
                    str(vendor_script),
                    "--profile",
                    str(prof),
                    "--rules",
                    str(rules_dir()),
                    "-o",
                    str(vendor_out),
                ],
                check=False,
                timeout=None,  # spans every device; the script applies per-request timeouts
            )
        paths.append(vendor_out)
        if vendor_proc.returncode != 0:
            rc = vendor_proc.returncode
    from pqdisco.storage import promote

    for p in paths:
        promote(Path(p))
    print("Collection outputs:")
    for p in paths:
        print(f"  {p}")
    return rc


def cmd_probe(args: argparse.Namespace) -> int:
    profile_path = Path(args.profile) if args.profile else None
    profile: dict = {}
    if profile_path:
        profile = load_profile(profile_path)
        blocked = _require_authorization(profile, for_active_probe=True)
        if blocked is not None:
            return blocked
    cust = _customer_filename_id(profile) if profile else None
    default_out = f"out/raw/network_probes_{cust}.jsonl" if cust else "out/raw/network_probes.jsonl"
    # If caller left the generic default and we know the customer, prefer scoped path
    out_arg = getattr(args, "out", None)
    if out_arg in (None, "out/raw/network_probes.jsonl") and cust:
        out = Path(default_out)
    else:
        out = Path(out_arg or default_out)
    if not out.is_absolute():
        out = workspace_root() / out
    script = collectors_dir() / "network" / "tls_ssh_probe.py"
    cmd = [sys.executable, str(script), "-o", str(out)]
    if profile_path:
        cmd.extend(["--profile", str(profile_path.resolve())])
    if args.host:
        cmd.extend(["--host", args.host, "--port", str(args.port)])
    if args.ssh_host:
        cmd.extend(["--ssh-host", args.ssh_host, "--ssh-port", str(args.ssh_port)])
    depth = getattr(args, "depth", None)
    if depth:
        cmd.extend(["--depth", str(depth)])
    # One process probes every target; the probe applies its own per-target timeouts.
    from pqdisco.storage import materialize_plaintext, promote

    if profile_path:
        with materialize_plaintext(profile_path.resolve()) as prof:
            # Replace --profile path with plaintext temp for sealed profiles.
            if "--profile" in cmd:
                i = cmd.index("--profile")
                cmd[i + 1] = str(prof)
            completed = proc.run(cmd, check=False, timeout=None)
    else:
        completed = proc.run(cmd, check=False, timeout=None)
    promote(out)
    return completed.returncode


def cmd_azure(args: argparse.Namespace) -> int:
    script = collectors_dir() / "cloud" / "azure" / "collect_azure_posture.py"
    profile = load_profile(Path(args.profile))
    blocked = _require_authorization(profile, for_active_probe=True)
    if blocked is not None:
        return blocked
    cust = _customer_filename_id(profile)
    default_out = f"out/raw/azure_{cust}.jsonl" if cust else "out/raw/azure.jsonl"
    out_arg = getattr(args, "out", None)
    if out_arg in (None, "out/raw/azure.jsonl") and cust:
        out = Path(default_out)
    else:
        out = Path(out_arg or default_out)
    if not out.is_absolute():
        out = workspace_root() / out
    from pqdisco.storage import materialize_plaintext, promote

    with materialize_plaintext(Path(args.profile).resolve()) as prof:
        rc = proc.run(
            [
                sys.executable,
                str(script),
                "--profile",
                str(prof),
                "-o",
                str(out),
            ],
            check=False,
            timeout=None,  # spans every subscription and service; SDK calls carry their own timeouts
        ).returncode
    promote(out)
    return rc


def write_findings_history(out_dir: Path, run_id: str, scored: list[dict]) -> Path:
    """Persist ``history/<run_id>_findings.json`` so plugins (e.g. drift tracking) can diff runs."""
    from pqdisco.fsutil import atomic_write_json
    from pqdisco.run_manifest import sanitize_path_id

    rid = sanitize_path_id(run_id)
    return atomic_write_json(Path(out_dir) / "history" / f"{rid}_findings.json", scored)


def cmd_score(args: argparse.Namespace) -> int:
    from pqdisco.run_manifest import annotate_findings, resolve_engagement_run_id, validate_finding_contract

    raw = Path(args.input)
    if not raw.is_absolute():
        raw = workspace_root() / raw
    rules = Path(args.rules) if args.rules else rules_dir()
    customer_id = getattr(args, "customer", None)
    out_base = raw.parent if raw.name == "raw" else workspace_root() / "out"
    if not customer_id:
        inferred = discover_customer_ids(raw)
        if len(inferred) > 1:
            print(
                "Multiple customer-scoped raw files found: "
                + ", ".join(inferred)
                + ". Pass --customer <id> to avoid cross-customer scoring."
            )
            return 2
        if len(inferred) == 1:
            customer_id = inferred[0]
            print(f"Inferred --customer {customer_id} from scoped raw filenames")
    try:
        run_id = resolve_engagement_run_id(out_base, str(customer_id or ""), getattr(args, "run_id", None))
    except ValueError as exc:
        print(f"Invalid --run-id: {exc}")
        return 2
    findings = merge_dir(raw, customer_id=customer_id)
    findings = annotate_findings(
        findings,
        run_id=run_id,
        customer_id=str(customer_id or ""),
    )
    contract_gaps = 0
    for f in findings:
        if validate_finding_contract(f):
            contract_gaps += 1
    if contract_gaps:
        print(f"WARN: {contract_gaps} finding(s) missing required contract fields")
    scored, score_errors = score_findings(findings, load_rules(rules))
    if score_errors:
        print(f"WARN: scoring recovered from {score_errors} classification error(s)")
    out_dir = Path(args.out or "out/scored")
    if not out_dir.is_absolute():
        out_dir = workspace_root() / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(out_dir / "findings.jsonl", scored)
    # Also dump JSON array for convenience
    import json

    from pqdisco.storage import write_text

    write_text(out_dir / "findings.json", json.dumps(scored, indent=2))
    write_text(out_dir / "run_id.txt", run_id + "\n")
    try:
        write_findings_history(out_dir, run_id, scored)
    except (OSError, ValueError) as exc:
        print(f"WARN: findings history not written: {exc}")
    print(f"Scored {len(scored)} findings → {out_dir} (run_id={run_id})")
    strict = getattr(args, "strict_contract", False)
    if strict and contract_gaps:
        return 2
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    scored_dir = Path(args.input)
    if not scored_dir.is_absolute():
        scored_dir = workspace_root() / scored_dir
    from pqdisco.merge import load_path
    from pqdisco.customer_reports import export_customer_reports
    from pqdisco.profile import load_customer_profile
    from pqdisco.run_manifest import resolve_engagement_run_id

    out_dir = Path(args.out or "out/report")
    if not out_dir.is_absolute():
        out_dir = workspace_root() / out_dir

    if getattr(args, "retry_pdf", False):
        renderer = plugins.pdf_renderer()
        if renderer is None:
            print(plugins.enterprise_hint("PDF export"), file=sys.stderr)
            return 1
        written = renderer.retry(out_dir)
        if not written:
            print(
                f"No PDFs produced — expected HTML under {out_dir} "
                "(executive_readiness.html, technician_migration.html).",
                file=sys.stderr,
            )
            return 1
        for p in written:
            print(f"Wrote {p}")
        return 0

    findings = []
    jsonl = scored_dir / "findings.jsonl"
    js = scored_dir / "findings.json"
    if jsonl.exists():
        findings = load_path(jsonl)
    elif js.exists():
        findings = load_path(js)
    else:
        findings = merge_dir(scored_dir)

    run_id = getattr(args, "run_id", None)
    if not run_id:
        rid_file = scored_dir / "run_id.txt"
        if rid_file.exists():
            from pqdisco.fsutil import read_text

            run_id = read_text(rid_file).strip() or None
    formats = [x.strip() for x in (args.format or "cbom,markdown,customer").split(",") if x.strip()]
    profile: dict = {}
    profile_name = "scan"
    if args.profile:
        profile = load_customer_profile(Path(args.profile))
        profile["_profile_path"] = str(Path(args.profile).resolve())
        profile["_no_persist"] = bool(getattr(args, "no_persist", False))
        profile["_findings_history_dir"] = str(scored_dir / "history")
        profile_name = (
            (profile.get("customer") or {}).get("name")
            or profile.get("profile_name")
            or profile.get("organization")
            or "scan"
        )
    cust_hint = str((profile.get("customer") or {}).get("id") or "")
    report_base = (
        scored_dir.parent.parent if scored_dir.parent.name == "scored" else workspace_root() / "out"
    )
    try:
        run_id = resolve_engagement_run_id(report_base, cust_hint, run_id)
    except ValueError as exc:
        print(f"Invalid --run-id: {exc}")
        return 2
    written = []
    if "cbom" in formats:
        written.append(export_cbom(findings, out_dir / "cbom.json"))
    written.extend(
        export_reports(
            findings,
            out_dir,
            [f for f in formats if f in {"markdown", "md", "html"}],
            profile_name=profile_name,
            profile=profile,
        )
    )
    # Executive RAG + technician migration pack when a customer profile is provided
    if args.profile:
        written.extend(
            export_customer_reports(findings, profile, out_dir, run_id=run_id)
        )
    for p in written:
        print(f"Wrote {p}")
    print(f"run_id={run_id}")
    return 0


def cmd_agent_bundle(args: argparse.Namespace) -> int:
    from pqdisco.agent_ops import bundle_agent, bundle_agent_all

    out = Path(args.output)
    if not out.is_absolute():
        out = workspace_root() / out
    customer_id = None
    profile_path = getattr(args, "profile", None)
    if profile_path:
        profile = load_profile(Path(profile_path))
        customer_id = (profile.get("customer") or {}).get("id") or profile.get("profile_name")
    plat = args.platform.lower()
    if plat == "all":
        paths = bundle_agent_all(out, customer_id=customer_id)
        for p in paths:
            print(f"Wrote {p}")
        return 0
    path = bundle_agent(out, plat, customer_id=customer_id)
    print(f"Wrote {path}")
    return 0


def cmd_agent_ingest(args: argparse.Namespace) -> int:
    import json
    import zipfile

    from pqdisco.agent_ops import (
        AgentIngestError,
        ingest_agent_pack,
        profile_agent_require_signature,
        resolve_agent_require_hmac,
    )

    out_base = Path(args.out)
    if not out_base.is_absolute():
        out_base = workspace_root() / out_base
    out_base.mkdir(parents=True, exist_ok=True)
    pack_path = Path(args.pack)
    allow_unsigned = bool(getattr(args, "allow_unsigned_agents", False))

    # Prefer pack manifest customer_id (same as API) so HMAC policy cannot be skipped
    # by omitting --profile while ingesting an agent engagement pack.
    profile: dict | None = None
    manifest_cid = ""
    try:
        with zipfile.ZipFile(pack_path) as zf:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        manifest_cid = str((manifest or {}).get("customer_id") or "").strip()
    except Exception as exc:  # noqa: BLE001
        if not allow_unsigned:
            print(f"Agent ingest failed: cannot read pack manifest: {exc}", file=sys.stderr)
            return 2

    if getattr(args, "profile", None):
        profile = load_profile(Path(args.profile))
        profile_cid = str(
            (profile.get("customer") or {}).get("id") or profile.get("profile_name") or ""
        ).strip()
        if manifest_cid and profile_cid and manifest_cid != profile_cid:
            print(
                f"Agent ingest failed: --profile customer_id={profile_cid} does not match "
                f"pack manifest customer_id={manifest_cid}",
                file=sys.stderr,
            )
            return 2
    elif manifest_cid:
        cand = workspace_root() / "profiles" / f"{manifest_cid}.yaml"
        if cand.is_file():
            profile = load_profile(cand)
        elif not allow_unsigned:
            print(
                f"Agent ingest failed: profile not found for pack customer_id={manifest_cid} "
                f"(pass --profile or --allow-unsigned-agents)",
                file=sys.stderr,
            )
            return 2

    require_hmac = resolve_agent_require_hmac(profile)
    require_signature = profile_agent_require_signature(profile)
    try:
        result = ingest_agent_pack(
            pack_path,
            out_base,
            require_checksum=not args.no_checksum,
            require_hmac=require_hmac,
            require_signature=require_signature,
            allow_unsigned_agents=allow_unsigned,
        )
    except AgentIngestError as exc:
        print(f"Agent ingest failed: {exc}", file=sys.stderr)
        return 2
    print(f"Ingested host_id={result.host_id} run_id={result.run_id} customer_id={result.customer_id}")
    for p in result.raw_paths:
        print(f"  raw: {p}")
    print(f"  manifest: {result.manifest_path}")
    return 0


def cmd_engage(args: argparse.Namespace) -> int:
    """doctor → collect → probe → optional azure → score → report → evidence + deliverable packs."""
    from pqdisco.doctor import doctor_exit_code, format_report, run_doctor
    from pqdisco.run_manifest import finalize_run, resolve_engagement_run_id, write_deliverable_zip

    profile_path = Path(args.profile)
    profile = load_profile(profile_path)
    dry_run = bool(getattr(args, "dry_run", False))

    blocked = _require_authorization(profile, for_active_probe=True)
    if blocked is not None:
        return blocked

    cust = _customer_filename_id(profile, default="customer") or "customer"
    raw_base_early = Path(profile.get("output_dir") or getattr(args, "out", None) or "out")
    if not raw_base_early.is_absolute():
        raw_base_early = workspace_root() / raw_base_early
    try:
        run_id = resolve_engagement_run_id(raw_base_early, str(cust), getattr(args, "run_id", None))
    except ValueError as exc:
        print(f"Invalid --run-id: {exc}")
        return 2
    setattr(args, "run_id", run_id)
    print(f"Starting engagement run_id={run_id}" + (" (dry-run rehearsal)" if dry_run else ""))

    if not getattr(args, "skip_doctor", False):
        report = run_doctor(profile_path)
        print(format_report(report))
        rc_doc = doctor_exit_code(report)
        if rc_doc != 0 and not getattr(args, "force", False):
            print("Doctor reported FAIL — use --force to continue or fix issues first.")
            return rc_doc

    raw_base = raw_base_early
    raw_base.mkdir(parents=True, exist_ok=True)
    (raw_base / "raw").mkdir(parents=True, exist_ok=True)

    collectors: list[str] = []
    manifest_extra: dict | None = None

    if dry_run:
        placeholder = raw_base / "raw" / f"_rehearsal_{cust}.jsonl"
        placeholder.write_text("", encoding="utf-8")
        collectors = ["engage-dry-run"]
        manifest_extra = {"dry_run": True, "rehearsal": True}
        print(f"Dry-run placeholder: {placeholder}")
    else:
        rc = cmd_collect(args)
        if rc != 0:
            return rc
        collectors.append("collect")

        probe_out = str(raw_base / "raw" / f"network_probes_{cust}.jsonl")
        rc_probe = cmd_probe(
            argparse.Namespace(
                profile=args.profile,
                out=probe_out,
                host=None,
                port=443,
                ssh_host=None,
                ssh_port=22,
                depth=getattr(args, "depth", None),
            )
        )
        collectors.append("probe")
        if rc_probe != 0:
            print(f"Probe step failed with exit {rc_probe}")
            return rc_probe

        if (profile.get("azure") or {}).get("enabled"):
            rc_az = cmd_azure(
                argparse.Namespace(
                    profile=args.profile,
                    out=str(raw_base / "raw" / f"azure_{cust}.jsonl"),
                )
            )
            collectors.append("azure")
            if rc_az != 0:
                print(f"Azure step failed with exit {rc_az}")
                return rc_az

    scored_out = str(raw_base / "scored" / str(cust))
    rc_score = cmd_score(
        argparse.Namespace(
            input=str(raw_base / "raw"),
            rules=None,
            out=scored_out,
            customer=str(cust),
            run_id=run_id,
        )
    )
    collectors.append("score")
    if rc_score != 0:
        return rc_score

    report_out = str(raw_base / "report" / str(cust))
    rc_report = cmd_report(
        argparse.Namespace(
            input=scored_out,
            out=report_out,
            format="cbom,markdown,html,customer",
            profile=args.profile,
            run_id=run_id,
            retry_pdf=False,
        )
    )
    collectors.append("report")
    artifacts = finalize_run(
        out_base=raw_base,
        run_id=run_id,
        customer_id=str(cust),
        profile_path=profile_path.resolve(),
        profile=profile,
        collectors=collectors,
        report_dir=Path(report_out),
        manifest_extra=manifest_extra,
    )
    deliverable = write_deliverable_zip(raw_base, run_id, Path(report_out))
    artifacts["deliverable_zip"] = deliverable
    print(f"Evidence pack: {artifacts.get('evidence_zip')}")
    print(f"Deliverable: {deliverable}")
    print(f"Manifest: {artifacts.get('manifest')}")
    return rc_report


def cmd_all(args: argparse.Namespace) -> int:
    """collect → probe → optional azure → score → customer reports (+ PDF when a PDF plugin is installed)."""
    from pqdisco.run_manifest import finalize_run, resolve_engagement_run_id

    profile_path = Path(args.profile)
    profile = load_profile(profile_path)
    blocked = _require_authorization(profile, for_active_probe=True)
    if blocked is not None:
        return blocked
    cust0 = _customer_filename_id(profile, default="customer") or "customer"
    raw_guess = Path(profile.get("output_dir") or getattr(args, "out", None) or "out")
    if not raw_guess.is_absolute():
        raw_guess = workspace_root() / raw_guess
    try:
        run_id = resolve_engagement_run_id(raw_guess, str(cust0), getattr(args, "run_id", None))
    except ValueError as exc:
        print(f"Invalid --run-id: {exc}")
        return 2
    setattr(args, "run_id", run_id)
    print(f"Starting engagement run_id={run_id}")
    collectors: list[str] = []
    rc = cmd_collect(args)
    if rc != 0:
        return rc
    collectors.append("collect")
    cust = _customer_filename_id(profile, default="customer") or "customer"
    raw_base = Path(profile.get("output_dir") or args.out or "out")
    if not raw_base.is_absolute():
        raw_base = workspace_root() / raw_base
    probe_out = str(raw_base / "raw" / f"network_probes_{cust}.jsonl")
    # Temporarily mark confirmed for nested probe (already checked above)
    rc_probe = cmd_probe(
        argparse.Namespace(
            profile=args.profile,
            out=probe_out,
            host=None,
            port=443,
            ssh_host=None,
            ssh_port=22,
            depth=getattr(args, "depth", None),
        )
    )
    if rc_probe != 0:
        print(f"Probe step failed with exit {rc_probe}")
        return rc_probe
    collectors.append("probe")
    if (profile.get("azure") or {}).get("enabled"):
        rc_az = cmd_azure(
            argparse.Namespace(
                profile=args.profile,
                out=str(raw_base / "raw" / f"azure_{cust}.jsonl"),
            )
        )
        if rc_az != 0:
            print(f"Azure step failed with exit {rc_az}")
            return rc_az
        collectors.append("azure")
    scored_out = str(raw_base / "scored" / str(cust))
    rc_score = cmd_score(
        argparse.Namespace(
            input=str(raw_base / "raw"),
            rules=None,
            out=scored_out,
            customer=str(cust),
            run_id=run_id,
        )
    )
    if rc_score != 0:
        return rc_score
    collectors.append("score")
    report_out = str(raw_base / "report" / str(cust))
    rc_report = cmd_report(
        argparse.Namespace(
            input=scored_out,
            out=report_out,
            format="cbom,markdown,html,customer",
            profile=args.profile,
            run_id=run_id,
        )
    )
    collectors.append("report")
    artifacts = finalize_run(
        out_base=raw_base,
        run_id=run_id,
        customer_id=str(cust),
        profile_path=profile_path.resolve(),
        profile=profile,
        collectors=collectors,
        report_dir=Path(report_out),
    )
    print(f"Evidence pack: {artifacts.get('evidence_zip')}")
    print(f"Manifest: {artifacts.get('manifest')}")
    return rc_report


def build_parser(prog: str = "pqdisco", version: str | None = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, description="pqdisco: post-quantum cryptography discovery and CNSA 2.0 readiness")
    p.add_argument("--version", action="version", version=f"%(prog)s {version or __version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="Create out/ dirs and optional targets.yaml")
    s.add_argument(
        "--doctor",
        action="store_true",
        help="After setup, print a short doctor health summary",
    )
    s.add_argument(
        "--profile",
        default=None,
        help="Optional profile path for --doctor summary",
    )
    s.set_defaults(func=cmd_init)

    s = sub.add_parser(
        "create",
        help="Create a customer profile (interactive prompts, or flags for UI/scripts)",
    )
    s.add_argument(
        "customer_id",
        help="Customer id / slug (written to profiles/<id>.yaml)",
    )
    s.add_argument("--name", default=None, help="Display name (default: customer id)")
    s.add_argument(
        "--engagement",
        default=None,
        help='Engagement title (default: "PQC / CNSA readiness assessment")',
    )
    s.add_argument("--ticket", default=None, help="Authorization ticket / SoW reference")
    s.add_argument("--notes", default=None, help="Authorization notes")
    s.add_argument(
        "--confirmed",
        action="store_true",
        help="Set authorization.confirmed=true (only after written authorization)",
    )
    s.add_argument("--contact-executive", default=None, dest="contact_executive")
    s.add_argument("--contact-technical", default=None, dest="contact_technical")
    s.add_argument(
        "--device",
        action="append",
        default=[],
        help=(
            "Device spec (repeatable). KEY=VALUE,... e.g. "
            "name=fw01,host=192.0.2.1,role=firewall,tls=true,ssh=true — "
            "or a bare host/IP"
        ),
    )
    s.add_argument(
        "--dir",
        default=None,
        help="Workspace directory (default: $PQDISCO_HOME or cwd); created if missing",
    )
    s.add_argument(
        "--no-init",
        action="store_true",
        help="Do not scaffold profiles/out/targets when missing",
    )
    s.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing profiles/<id>.yaml",
    )
    s.add_argument(
        "--non-interactive",
        action="store_true",
        help="Never prompt; use flags/defaults only (for UI/scripts/CI)",
    )
    s.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Same as --non-interactive",
    )
    s.set_defaults(func=cmd_create)

    s = sub.add_parser(
        "doctor",
        help="Check Python, packages, collectors, rules, external tools, plugins, and environment health",
    )
    s.add_argument(
        "--profile",
        default=None,
        help="Optional customer profile to validate (devices / authorization)",
    )
    s.add_argument(
        "--fix",
        action="store_true",
        help="Automatically apply safe environment fixes without prompting",
    )
    s.add_argument(
        "--no-fix",
        action="store_true",
        help="Only report issues; never prompt or auto-fix",
    )
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("collect", help="Run OS host collectors (+ vendor profile entries)")
    s.add_argument("--profile", required=True)
    s.add_argument("--out", default=None)
    s.add_argument(
        "--self-test",
        dest="self_test",
        action="store_true",
        help="Emit golden-shaped synthetic host JSONL without running OS collectors",
    )
    s.add_argument("--run-id", dest="run_id", default=None, help="Engagement run id (agent ingest gate)")
    s.add_argument(
        "--allow-missing-agents",
        action="store_true",
        help="Continue when hosts with collection:agent lack ingested evidence packs",
    )
    s.add_argument(
        "--allow-unsigned-agents",
        action="store_true",
        help="Lab bypass for agent pack HMAC on pqdisco agent ingest",
    )
    s.set_defaults(func=cmd_collect)

    s = sub.add_parser("probe", help="Active TLS/SSH probes")
    s.add_argument("--profile", default=None)
    s.add_argument("--host", default=None)
    s.add_argument("--port", type=int, default=443)
    s.add_argument("--ssh-host", default=None)
    s.add_argument("--ssh-port", type=int, default=22)
    s.add_argument("--out", default="out/raw/network_probes.jsonl")
    s.add_argument(
        "--depth",
        choices=("standard", "deep"),
        default=None,
        help="Probe depth override (default: profile probe_depth / probes.depth)",
    )
    s.set_defaults(func=cmd_probe)

    s = sub.add_parser("azure", help="Azure posture collector")
    s.add_argument("--profile", required=True)
    s.add_argument("--out", default="out/raw/azure.jsonl")
    s.set_defaults(func=cmd_azure)

    s = sub.add_parser("score", help="Merge raw findings and apply CNSA/NSA rules")
    s.add_argument("--in", dest="input", default="out/raw")
    s.add_argument("--rules", default=None)
    s.add_argument("--out", default="out/scored")
    s.add_argument("--customer", default=None, help="Only merge raw files whose names include this customer id")
    s.add_argument("--run-id", dest="run_id", default=None, help="Engagement run id (auto-generated if omitted)")
    s.add_argument(
        "--strict-contract",
        action="store_true",
        help="Exit 2 when findings lack required contract fields after annotation",
    )
    s.set_defaults(func=cmd_score)

    s = sub.add_parser(
        "report",
        help="Export CBOM / Markdown / HTML + executive RAG & technician packs (with --profile)",
    )
    s.add_argument("--in", dest="input", default="out/scored")
    s.add_argument("--out", default="out/report")
    s.add_argument("--format", default="cbom,markdown,customer")
    s.add_argument("--profile", default=None, help="Customer profile YAML (enables RAG reports)")
    s.add_argument("--run-id", dest="run_id", default=None, help="Engagement run id for history snapshots")
    s.add_argument(
        "--retry-pdf",
        action="store_true",
        help="Only re-export PDFs from existing HTML in --out (requires a PDF plugin; skips merge/score/report)",
    )
    s.add_argument(
        "--no-persist",
        "--no-poam-persist",
        dest="no_persist",
        action="store_true",
        help="Plugins build stateful artifacts (e.g. the Enterprise POA&M tracker) in memory only",
    )
    s.set_defaults(func=cmd_report)

    s = sub.add_parser(
        "all",
        help="collect + probe + score + customer executive/technician reports",
    )
    s.add_argument("--profile", required=True, help="Customer profile with devices[] inventory")
    s.add_argument("--out", default=None)
    s.add_argument("--run-id", dest="run_id", default=None, help="Engagement run id (auto-generated if omitted)")
    s.add_argument(
        "--allow-missing-agents",
        action="store_true",
        help="Continue when hosts with collection:agent lack ingested evidence packs",
    )
    s.add_argument(
        "--allow-unsigned-agents",
        action="store_true",
        help="Lab bypass for agent pack HMAC on pqdisco agent ingest",
    )
    s.set_defaults(func=cmd_all)

    s = sub.add_parser(
        "engage",
        help="Full offline engagement: doctor → collect → probe → score → reports → evidence/deliverable zips",
    )
    s.add_argument("--profile", required=True, help="Customer profile with devices[] inventory")
    s.add_argument("--out", default=None, help="Output base (default: profile output_dir or out/)")
    s.add_argument("--run-id", dest="run_id", default=None, help="Engagement run id (auto-generated if omitted)")
    s.add_argument(
        "--dry-run",
        action="store_true",
        help="Rehearsal only: placeholder raw + manifest, no active probes or host collection",
    )
    s.add_argument(
        "--force",
        action="store_true",
        help="Continue engage when doctor reports FAIL",
    )
    s.add_argument(
        "--skip-doctor",
        action="store_true",
        help="Skip doctor preflight (not recommended for production)",
    )
    s.add_argument(
        "--allow-missing-agents",
        action="store_true",
        help="Continue when hosts with collection:agent lack ingested evidence packs",
    )
    s.add_argument(
        "--allow-unsigned-agents",
        action="store_true",
        help="Lab bypass for agent pack HMAC on pqdisco agent ingest",
    )
    s.set_defaults(func=cmd_engage)

    agent = sub.add_parser("agent", help="Offline host agent bundles and evidence ingest")
    agent_sub = agent.add_subparsers(dest="agent_cmd", required=True)

    ab = agent_sub.add_parser("bundle", help="Zip offline agent + collectors for customer hosts")
    ab.add_argument(
        "--platform",
        required=True,
        choices=["windows", "linux", "all"],
        help="Target OS bundle (all → *_windows.zip and *_linux.zip)",
    )
    ab.add_argument("-o", "--output", required=True, help="Output .zip path or stem when --platform all")
    ab.add_argument(
        "--profile",
        default=None,
        help="Customer profile YAML (binds customer_id into agent-keys metadata)",
    )
    ab.set_defaults(func=cmd_agent_bundle)
    ai = agent_sub.add_parser("ingest", help="Validate and import customer evidence.zip")
    ai.add_argument("pack", help="Path to evidence.zip from offline agent")
    ai.add_argument(
        "--out",
        default="out",
        help="Orchestrator output base (raw/ and runs/<run_id>/ updated)",
    )
    ai.add_argument(
        "--no-checksum",
        action="store_true",
        help="Skip SHA256SUMS verification (not recommended)",
    )
    ai.add_argument(
        "--profile",
        default=None,
        help="Customer profile YAML (agent.require_hmac default when collection: agent)",
    )
    ai.add_argument(
        "--allow-unsigned-agents",
        action="store_true",
        help="Lab bypass: skip mandatory HMAC when profile requires signed agent packs",
    )
    ai.set_defaults(func=cmd_agent_ingest)

    for register in plugins.cli_commands():
        register(sub)
    for name, help_text in plugins.ENTERPRISE_COMMANDS.items():
        if name not in sub.choices:
            s = sub.add_parser(name, help=f"{help_text} (requires PQDisco Enterprise)", add_help=False)
            s.add_argument("rest", nargs=argparse.REMAINDER)
            s.set_defaults(func=_enterprise_only(name))

    return p


def _enterprise_only(name: str):
    def run(_args: argparse.Namespace) -> int:
        print(plugins.enterprise_hint(f"`pqdisco {name}`"), file=sys.stderr)
        return 2

    return run


def main(argv: list[str] | None = None, *, prog: str = "pqdisco", version: str | None = None) -> None:
    """Run the CLI. Embedding launchers pass their own ``prog``/``version`` after calling
    ``pqdisco.plugins.register`` for their features."""
    proc.disable_cwd_exe_search()
    parser = build_parser(prog, version)
    args = parser.parse_args(argv)
    try:
        rc = args.func(args)
    except subprocess.TimeoutExpired as exc:
        parts = [str(c) for c in exc.cmd] if isinstance(exc.cmd, (list, tuple)) else [str(exc.cmd)]
        scripts = [p for p in parts[1:] if p.lower().endswith((".py", ".ps1", ".sh"))]
        cmd = Path(scripts[0] if scripts else parts[0]).name
        print(
            f"pqdisco: {cmd} did not finish within {exc.timeout:.0f}s and was stopped. "
            "Raise the limit with PQDISCO_SUBPROCESS_TIMEOUT (seconds, or 0 for none) and re-run.",
            file=sys.stderr,
        )
        rc = 124
    raise SystemExit(rc)


if __name__ == "__main__":
    main()
