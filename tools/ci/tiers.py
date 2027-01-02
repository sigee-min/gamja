"""Check nextest discovery, execution and deadlines against the checked-in profiles."""
import math
from pathlib import Path
import re
import tomllib
import xml.etree.ElementTree as ET

CONFIG = Path(__file__).resolve().parents[2] / ".config/nextest.toml"


def budgets(config):
    profiles = tomllib.loads(config)["profile"]
    if profiles["default"]["retries"] != 0 or "default-filter" in profiles["default"]:
        raise ValueError("default discovery must be exhaustive without retries")
    result = {}
    for name, cap in (("default", 60), ("fast", 90), ("durability", 60), ("e2e", 60), ("heavy", 300)):
        profile = profiles[name]
        timeout = profile["slow-timeout"]
        seconds = int(timeout["period"].removesuffix("s")) * timeout["terminate-after"]
        if (not re.fullmatch("[1-9][0-9]*s", timeout["period"]) or not 0 < seconds <= cap
                or set(timeout) != {"period", "terminate-after"} or profile.get("retries", 0) != 0
                or any("slow-timeout" in o or "retries" in o for o in profile.get("overrides", []))):
            raise ValueError(f"invalid {name} deadline or retry override")
        result[name] = seconds
    return result


def modules(profile):
    """Read the binary-scoped module prefixes used by nextest, never individual test names."""
    config = tomllib.loads(CONFIG.read_text())["profile"]
    result = set()
    for term in config[profile]["default-filter"].split("|"):
        match = re.fullmatch(r"\(binary_id\(=([\w:-]+)\) & test\(/\^([\w:]+)::/\)\)", term.strip())
        if not match or match.groups() in result:
            raise ValueError(f"invalid or duplicate {profile} module: {term}")
        result.add(match.groups())
    return result


def durable_targets():
    """Cargo targets that own durability cases, read from the profile filter itself."""
    terms = tomllib.loads(CONFIG.read_text())["profile"]["durability"]["default-filter"]
    owners = re.findall(r"package\(([\w-]+)\) & (?:binary\(([\w-]+)\)|kind\(lib\))", terms)
    if len(owners) != terms.count("package("):
        raise ValueError("durability filter names a package without one Cargo target")
    return {pkg: {f"test:{name}" if name else "lib" for key, name in owners if key == pkg} for pkg, _ in owners}


def cases(data):
    for binary, suite in data["rust-suites"].items():
        for name, case in suite["testcases"].items():
            yield f"{binary} {name}", case


def matches(case):
    return case["filter-match"]["status"] == "matches"


def validate_inventory(discovered, selected, *, scheduled=False):
    """Derive eligibility from unfiltered discovery before comparing selected sets."""
    expected = set()
    heavy = modules("heavy")
    manual = modules("manual")
    for binary, module in heavy:
        suite = discovered["rust-suites"].get(binary)
        if not suite or suite["status"] != "listed":
            if scheduled:
                raise ValueError(f"missing heavy binary {binary}")
            continue
        members = [case for name, case in suite["testcases"].items() if name.startswith(module + "::")]
        if not any(c["ignored"] for c in members):
            raise ValueError(f"missing heavy module {binary} {module}")
        if module.split("::")[-1] == "scale" and not any(not c["ignored"] for c in members):
            raise ValueError(f"missing witness in {binary} {module}")
    for key, case in cases(discovered):
        binary, name = key.split(" ", 1)
        if case["ignored"]:
            owners = [group for group in (heavy, manual) for b, prefix in group
                      if b == binary and name.startswith(prefix + "::")]
            if len(owners) != 1:
                raise ValueError(f"unclassified or overlapping ignored test {key}")
            if scheduled and owners[0] is heavy:
                expected.add(key)
        elif not scheduled and matches(case):
            expected.add(key)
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
        if not math.isfinite(duration) or duration < 0 or (budget and duration >= budget):
            raise ValueError(f"{key} duration={duration}s budget={budget}s")
        if any(case.find(tag) is not None for tag in ("skipped", "failure", "error")) or key in seen:
            raise ValueError(f"unexpected skipped or duplicate test {key}")
        seen.add(key)
    return seen
