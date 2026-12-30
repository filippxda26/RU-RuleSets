#!/usr/bin/env python3
"""Refresh or verify the RU sing-box rule sets with the current address policy."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from bisect import bisect_right
from datetime import date
from urllib.parse import urlsplit
from pathlib import Path

from audit_ownership import AUDIT_SCHEMA_VERSION
from ru_ip_policy import (
    VERSIONS, cidrs, download_sources, interval, load_policy, merge,
    network, subtract, utc_today,
)

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = {"domain", "domain_suffix", "domain_keyword", "domain_regex"}
IP_FIELDS = {"ip_cidr", "source_ip_cidr", "default_interface_address"}
GEOSITE_FIELDS = DOMAINS | IP_FIELDS | {"type", "invert", "network_interface_address"}


def read_json(path):
    def unique_keys(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError(f"{path}: duplicate JSON key")
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


def exclusions(root):
    path = root / "geoip/foreign-company-exclusions.txt"
    denied = [network(line) for raw in path.read_text(encoding="utf-8").splitlines()
              if (line := raw.split("#", 1)[0].strip())]
    for filename in ("audit/cache.json", "audit/manual-evidence.json"):
        for key, entry in read_json(root / filename).items():
            if not key.startswith("ip:") or entry.get("status") != "foreign":
                continue
            if filename == "audit/cache.json" and entry.get("audit_version") != AUDIT_SCHEMA_VERSION:
                continue
            if (entry.get("country") not in {"RU", "ZZ", "EU", "UN", "AP", None}
                    and entry.get("organization") and entry.get("source")):
                denied.append(network(key.removeprefix("ip:")))
    # Preserve the existing restriction on this /14. The /22 still needs all sources.
    denied.extend(network("85.172.0.0/14").address_exclude(network("85.175.96.0/22")))
    return denied


def confirmed_exceptions(root, today):
    path = root / "geoip/confirmed-exceptions.json"
    records = read_json(path)
    if not isinstance(records, dict):
        raise ValueError(f"{path}: expected a mapping of CIDRs to reviewed evidence")
    approved = []
    fields = {"country", "organization", "asn", "reviewed_on", "reason", "sources"}
    for prefix, record in records.items():
        net = network(prefix)
        if str(net) != prefix:
            raise ValueError(f"{path}: noncanonical exception {prefix}")
        if (not isinstance(record, dict) or set(record) != fields
                or record["country"] != "RU"
                or type(record["asn"]) is not int or not 1 <= record["asn"] <= 4294967295
                or any(not isinstance(record[key], str) or not record[key].strip()
                       for key in ("organization", "reason", "reviewed_on"))):
            raise ValueError(f"{path}: incomplete Russian evidence for {prefix}")
        reviewed = date.fromisoformat(record["reviewed_on"])
        if reviewed.isoformat() != record["reviewed_on"] or reviewed > today:
            raise ValueError(f"{path}: invalid review date for {prefix}")
        sources = record["sources"]
        if not isinstance(sources, list) or len(sources) < 2:
            raise ValueError(f"{path}: at least two evidence sources required for {prefix}")
        hosts = set()
        for source in sources:
            if not isinstance(source, str):
                raise ValueError(f"{path}: invalid evidence URL for {prefix}")
            url = urlsplit(source)
            if url.scheme != "https" or not url.hostname or url.username or url.password:
                raise ValueError(f"{path}: invalid evidence URL for {prefix}")
            hosts.add(url.hostname.lower().removeprefix("www."))
        if len(hosts) < 2:
            raise ValueError(f"{path}: independent evidence hosts required for {prefix}")
        approved.append(net)
    return approved


def strings(value, label):
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not values or any(not isinstance(s, str) or not s for s in values):
        raise ValueError(f"{label}: expected nonempty string(s)")
    return values


def validate_addresses(networks, policy, counts, label, inverted):
    groups = {4: [], 6: []}
    for net in networks:
        version = net.version
        span = interval(net)
        if inverted:
            raise ValueError(f"{label}: inverted IP match can match out-of-policy addresses")
        if policy is not None:
            allowed = policy[version]
            i = bisect_right(allowed, (span[0], float("inf"))) - 1
            if i < 0 or allowed[i][1] < span[1]:
                raise ValueError(f"{label}: {net} is not entirely confirmed as RU")
        counts[version] += 1
        groups[version].append(span)
    normalized = []
    for version, spans in groups.items():
        union = merge(spans)
        if sum(b - a for a, b in union) != sum(b - a for a, b in spans):
            raise ValueError(f"{label}: duplicate or overlapping IPv{version} entries")
        normalized.extend(str(net) for net in cidrs(version, union))
    return normalized


def domain_address(value):
    # A literal embedded in a domain field still has to pass the country policy.
    token = value.strip(".")
    if token.startswith("[") and token.endswith("]"):
        token = token[1:-1]
    try:
        return network(token)
    except ValueError:
        return None


def normalize_rule(rule, policy, counts, label, version, parent_inverted=False):
    if not isinstance(rule, dict) or type(rule.get("invert", False)) is not bool:
        raise ValueError(f"{label}: invalid headless rule")
    inverted = parent_inverted or rule.get("invert", False)
    if rule.get("type") == "logical":
        if (rule.keys() - {"type", "mode", "rules", "invert"}
                or rule.get("mode") not in ("and", "or")
                or not isinstance(rule.get("rules"), list) or not rule["rules"]):
            raise ValueError(f"{label}: invalid logical rule")
        normalized = {"type": "logical", "mode": rule["mode"], "rules": [
            normalize_rule(child, policy, counts, f"{label}.rules[{i}]", version, inverted)
            for i, child in enumerate(rule["rules"])
        ]}
    else:
        if rule.keys() - GEOSITE_FIELDS or rule.get("type", "default") != "default":
            raise ValueError(f"{label}: unsupported GeoSite rule fields")
        normalized = {}
        for key, value in rule.items():
            field = f"{label}.{key}"
            if key in IP_FIELDS:
                nets = (network(s) for s in strings(value, field))
                normalized[key] = validate_addresses(nets, policy, counts, field, inverted)
            elif key == "network_interface_address":
                if not isinstance(value, dict) or not value:
                    raise ValueError(f"{field}: expected a nonempty interface mapping")
                normalized[key] = {}
                for interface, addresses in value.items():
                    nets = (network(s) for s in strings(addresses, field))
                    normalized[key][interface] = validate_addresses(nets, policy, counts, field, inverted)
            elif key in DOMAINS:
                entries = strings(value, field)
                if key != "domain_regex":
                    literals = [net for s in entries if (net := domain_address(s)) is not None]
                    validate_addresses(literals, policy, counts, field, inverted)
                entries = set(entries)
                if key == "domain_suffix" and version == 1:
                    # In SRS v1 the bare suffix already covers its dotted variant.
                    entries = {s for s in entries if not s.startswith(".") or s[1:] not in entries}
                normalized[key] = sorted(entries)
        if not normalized:
            raise ValueError(f"{label}: empty rule")
    if rule.get("invert"):
        normalized["invert"] = True
    return normalized


def validate(path, kind, policy):
    data = read_json(path)
    if (not isinstance(data, dict) or set(data) != {"version", "rules"}
            or type(data["version"]) is not int or data["version"] not in (1, 2, 3, 4)
            or not isinstance(data["rules"], list) or not data["rules"]):
        raise ValueError(f"{path}: invalid sing-box source")
    counts = {4: 0, 6: 0}
    if kind == "geoip":
        if len(data["rules"]) != 1 or not isinstance(data["rules"][0], dict) or set(data["rules"][0]) != {"ip_cidr"}:
            raise ValueError(f"{path}: GeoIP must have one positive ip_cidr rule")
    rules = [normalize_rule(rule, policy, counts, f"{path}: rules[{i}]", data["version"])
             for i, rule in enumerate(data["rules"])]
    if kind == "geoip" and not all(counts.values()):
        raise ValueError(f"{path}: GeoIP must include IPv4 and IPv6")
    return {"version": data["version"], "rules": rules}, counts


def report_changes(current, policy):
    entries = current["rules"][0]["ip_cidr"]
    for version in VERSIONS:
        old = [interval(net) for text in entries if (net := network(text)).version == version]
        allowed = policy[version]
        full = partial = 0
        for start, end in old:
            i = bisect_right(allowed, (start, float("inf"))) - 1
            if i >= 0 and allowed[i][1] >= end:
                continue
            if ((i >= 0 and allowed[i][1] > start)
                    or (i + 1 < len(allowed) and allowed[i + 1][0] < end)):
                partial += 1
            else:
                full += 1
        removed = sum(1 for _ in cidrs(version, subtract(merge(old), allowed)))
        print(f"IPv{version}: previous={len(old)}; fully excluded={full}; "
              f"partially excluded={partial}; removed address space={removed} CIDRs")


def verify_srs(sing_box, binary, decoded, kind, source, policy):
    subprocess.run([sing_box, "rule-set", "decompile", "--output", str(decoded), str(binary)], check=True)
    actual, counts = validate(decoded, kind, policy)
    if actual != source:
        raise ValueError(f"{binary}: decompiled rules differ from the validated JSON")
    print(f"{kind}/ru.srs: confirmed IPv4={counts[4]}, IPv6={counts[6]}; round-trip OK")


def run(root, sing_box, sources_dir=None, check=False, dry_run=False):
    today = utc_today()
    with tempfile.TemporaryDirectory(prefix="ru-rules-", dir=root) as workspace:
        temp = Path(workspace)
        if sources_dir is None:
            sources_dir = temp
            download_sources(sources_dir, today)
        policy = load_policy(sources_dir, exclusions(root), today, confirmed_exceptions(root, today))
        geoip = root / "geoip/ru.json"
        geosite = root / "geosite/ru.json"
        staged_geoip = temp / "geoip.json"
        if not check:
            previous = read_json(geoip)
            validate(geoip, "geoip", None)
            report_changes(previous, policy)
            refreshed = [str(n) for v in VERSIONS for n in cidrs(v, policy[v])]
            source = {"version": previous["version"], "rules": [{"ip_cidr": refreshed}]}
            staged_geoip.write_text(json.dumps(source, separators=(",", ":")), encoding="utf-8")
        sources = {"geoip": geoip if check else staged_geoip, "geosite": geosite}
        expected = {}
        for kind, path in sources.items():
            expected[kind], counts = validate(path, kind, policy)
            print(f"{kind}/ru.json: confirmed IPv4={counts[4]}, IPv6={counts[6]}")
        for kind, path in sources.items():
            binary = root / kind / "ru.srs" if check else temp / f"{kind}.srs"
            if not check:
                subprocess.run([sing_box, "rule-set", "compile", "--output", str(binary), str(path)], check=True)
            verify_srs(sing_box, binary, temp / f"{kind}-decoded.json", kind, expected[kind], policy)
        if not (check or dry_run):
            os.replace(staged_geoip, geoip)
            for kind in sources:
                os.replace(temp / f"{kind}.srs", root / kind / "ru.srs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify the committed JSON and SRS files")
    mode.add_argument("--dry-run", action="store_true", help="build and verify temporary SRS files only")
    parser.add_argument("--sing-box", default="sing-box", help="path to the sing-box executable")
    parser.add_argument("--sources-dir", type=Path, help="use a downloaded set of current source files")
    args = parser.parse_args()
    try:
        run(ROOT, args.sing_box, args.sources_dir, args.check, args.dry_run)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, subprocess.CalledProcessError) as exc:
        print(f"RU rule set verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
