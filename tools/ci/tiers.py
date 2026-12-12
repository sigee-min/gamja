"""Check nextest discovery, execution and deadlines against the checked-in profiles."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

CONFIG = Path(__file__).resolve().parents[2] / ".config/nextest.toml"
# Contracts between the scheduled fixtures and their PR witnesses. Only the
# nextest profiles select tests. This table verifies discovery in each binary.
WITNESSES = {
    "gamja-agent": (
        "table_runtime::auto_rag::bucket_tests::ac1_backfill_10k_objects_and_crash_restart_resume_zero_reembeds",
        "table_runtime::auto_rag::bucket_tests::ac1_backfill_restart_zero_reembeds", 1),
    "gamja-gw-rdb::data_api_result_cap": (
        "data_api_max_rows_and_max_bytes_cap_five_million_row_select",
        "data_api_max_rows_and_max_bytes_cap", 0),
    "volume::integration": (
        "transaction_store::delta_overlay_sustained_20k_ops_bg_flush_drop_join_and_rpo0_recovery",
        "transaction_store::delta_overlay_bg_flush_drop_join_and_rpo0_recovery", 1),
}

# Ignored subprocess entry points and opt-in benchmarks are deliberately outside CI.
MANUAL = {
    "auth authz::denial_tests::denial_persistence_p99_budget",
    "filesystem::integration recovery::crash_worker",
    "gamja-gw-s3 integration_tests::denial_latency::gateway_deny_p99_during_100k_flood_within_5_percent",
    "pool block::approval::tests::block_approval_crash_child",
    "pool block::migration::tests::live_cow_crash_child",
    "pool block::migration::tests::target_import_window_crash_child",
    "pool block::tests::cow_peer_claim_crash_child",
    "pool block::tier::tests::cold_crash_child",
    "pool owner::files_approval::tests::mixed_approval_crash_child",
    "rdb::wave18c_k4_harness d5a_full_scan_timeout_unset_benchmark",
    "table engine::branch_search::tests::branch_search_1m_scale_property_200_queries",
    "transport::integration block_import::block_import_target",
}


def budgets(config):
    profiles = tomllib.loads(config)["profile"]
    if profiles["default"]["retries"] != 0 or "default-filter" in profiles["default"]:
        raise ValueError("default discovery must be exhaustive without retries")
    result = {}
    for name, cap in (("default", 60), ("fast", 90), ("durability", 60), ("e2e", 60)):
        profile = profiles[name]
        timeout = profile["slow-timeout"]
        seconds = int(timeout["period"].removesuffix("s")) * timeout["terminate-after"]
        if (not re.fullmatch("[1-9][0-9]*s", timeout["period"]) or not 0 < seconds <= cap
                or set(timeout) != {"period", "terminate-after"} or profile.get("retries", 0) != 0
                or any("slow-timeout" in o or "retries" in o for o in profile.get("overrides", []))):
            raise ValueError(f"invalid {name} deadline or retry override")
        result[name] = seconds
    return result


def heavy_cases():
    expression = tomllib.loads(CONFIG.read_text())["profile"]["heavy"]["default-filter"]
    return {re.fullmatch(r"test\(=([\w:]+)\)", term.strip())[1] for term in expression.split("|")}


def cases(data):
    for binary, suite in data["rust-suites"].items():
        for name, case in suite["testcases"].items():
            yield f"{binary} {name}", case


def validate_inventory(discovered, selected):
    heavy = heavy_cases()
    expected = set()
    for key, case in cases(discovered):
        if case["filter-match"]["status"] != "matches":
            continue
        nightly = key.split(" ", 1)[1] in heavy
        if case["ignored"] != (nightly or key in MANUAL):
            raise ValueError(f"unclassified or incorrectly ignored test {key}")
        if not case["ignored"]:
            expected.add(key)
    for binary, (full, small, index) in WITNESSES.items():
        suite = discovered["rust-suites"].get(binary)
        if suite and suite["status"] == "listed":
            if full not in suite["testcases"] or full not in heavy or f"{binary} {small}" not in selected[index]:
                raise ValueError(f"missing full scale or PR witness in {binary}")
    seen = set()
    for group in selected:
        if seen & group:
            raise ValueError(f"duplicate tests {seen & group}")
        seen.update(group)
    if seen != expected:
        raise ValueError(f"uncovered or extra tests {seen ^ expected}")


def executed(path, budget=None):
    seen = set()
    for case in ET.parse(path).iter("testcase"):
        key = f"{case.attrib['classname']} {case.attrib['name']}"
        duration = float(case.attrib["time"])
        if case.find("skipped") is not None or key in seen:
            raise ValueError(f"unexpected skipped or duplicate test {key}")
        if budget and duration >= budget:
            raise ValueError(f"{key} duration={duration}s budget={budget}s")
        seen.add(key)
    return seen


def check_heavy(ids):
    names = [key.split(" ", 1)[1] for key in ids]
    if len(names) != len(set(names)) or set(names) != heavy_cases():
        raise ValueError(f"nightly inventory mismatch {names}")
    print("Nightly coverage", sorted(ids))


if __name__ == "__main__":
    if sys.argv[1] == "discover":
        data = json.loads(subprocess.check_output([
            "cargo", "nextest", "list", "--locked", "--workspace", "--profile", "heavy",
            "--run-ignored", "only", "--message-format", "json",
        ]))
        check_heavy({key for key, case in cases(data) if case["filter-match"]["status"] == "matches"})
    elif sys.argv[1] == "executed":
        check_heavy(executed("target/nextest/heavy/junit.xml"))
    else:
        raise SystemExit("expected discover or executed")
