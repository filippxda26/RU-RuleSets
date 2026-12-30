"""Build the RU address policy from complete, dated registration and GeoIP data."""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import ipaddress
import re
import shutil
import time
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from datetime import date, datetime, timedelta, timezone

VERSIONS = (4, 6)
REGISTRIES = {"afrinic", "apnic", "arin", "lacnic", "ripencc"}
SOURCES = {
    "nro.txt": "https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats",
    "iana4.csv": "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
    "iana6.csv": "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
    "ip2loc4.zip": "https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.CSV.ZIP",
    "ip2loc6.zip": "https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.IPV6.CSV.ZIP",
}
DBIP_URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
COUNTRY_CODE = re.compile(r"[A-Z]{2}")
DECIMAL = re.compile(r"[0-9]+")


def network(text):
    """Parse netip-style CIDRs and literal addresses without host-bit truncation."""
    addr, slash, prefix = text.partition("/")
    if "%" in addr or (slash and (not DECIMAL.fullmatch(prefix) or str(int(prefix)) != prefix)):
        raise ValueError(f"Invalid IP/CIDR: {text!r}")
    address = ipaddress.ip_address(addr)
    return ipaddress.ip_network((address, int(prefix) if slash else address.max_prefixlen))


def interval(net):
    # Half-open intervals also represent a range ending at the maximum IP.
    return int(net.network_address), int(net.broadcast_address) + 1


def merge(ranges):
    result = []
    for start, end in sorted(ranges):
        if result and start <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((start, end))
    return result


def intersect(left, right):
    i = j = 0
    while i < len(left) and j < len(right):
        start = max(left[i][0], right[j][0])
        end = min(left[i][1], right[j][1])
        if start < end:
            yield start, end
        if left[i][1] <= right[j][1]:
            i += 1
        else:
            j += 1


def subtract(left, right):
    j = 0
    for start, end in left:
        while j < len(right) and right[j][0] < end:
            cut_start, cut_end = right[j]
            if cut_start > start:
                yield start, cut_start
            start = max(start, cut_end)
            if start >= end:
                break
            j += 1
        if start < end:
            yield start, end


def cidrs(version, ranges):
    address = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    for start, end in ranges:
        yield from ipaddress.summarize_address_range(address(start), address(end - 1))


def download_one(url, path):
    request = urllib.request.Request(url, headers={"User-Agent": "RU-RuleSets/2.0"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as response, path.open("wb") as target:
                shutil.copyfileobj(response, target)
            return
        except OSError as exc:
            if attempt == 2 or (isinstance(exc, urllib.error.HTTPError) and exc.code == 404):
                raise
            time.sleep(2 ** attempt)


def dbip_months(today):
    current = today.replace(day=1)
    yield current.strftime("%Y-%m")
    # Allow for DB-IP's monthly release to arrive after the calendar rolls over.
    if today.day <= 7:
        yield (current - timedelta(days=1)).strftime("%Y-%m")


def download_sources(directory, today):
    for filename, url in SOURCES.items():
        download_one(url, directory / filename)
    months = list(dbip_months(today))
    for month in months:
        filename = f"dbip-country-lite-{month}.csv.gz"
        try:
            download_one(DBIP_URL.format(month), directory / filename)
            return
        except urllib.error.HTTPError as exc:
            if exc.code != 404 or month == months[-1]:
                raise


def check_date(label, stamp, today, max_age):
    if not 0 <= (today - stamp).days <= max_age:
        raise ValueError(f"{label} snapshot date {stamp} is outside the allowed age of {max_age} days")
    print(f"{label}: snapshot={stamp}")


def read_nro(lines, today):
    positive = {4: [], 6: []}
    negative = {4: [], 6: []}
    header = None
    summaries, counts = {}, Counter()
    seen = {4: set(), 6: set()}
    types = {"asn", "ipv4", "ipv6"}
    for number, line in enumerate(lines, 1):
        if not (line := line.strip()) or line.startswith("#"):
            continue
        fields = line.split("|")
        if header is None:
            if len(fields) != 7 or fields[:2] != ["2", "nro"]:
                raise ValueError("Invalid NRO report header")
            header = int(fields[3])
            check_date("NRO", datetime.strptime(fields[5], "%Y%m%d").date(), today, 3)
            continue
        if len(fields) < 6 or fields[2] not in types:
            raise ValueError(f"NRO line {number}: invalid record")
        registry, country, kind, start, size, stamp = fields[:6]
        if stamp == "summary":
            if fields[:2] != ["nro", "*"] or start != "*" or kind in summaries:
                raise ValueError(f"NRO line {number}: invalid summary")
            summaries[kind] = int(size)
            continue
        if len(fields) < 7 or registry not in REGISTRIES | {"iana"}:
            raise ValueError(f"NRO line {number}: invalid registry record")
        status = fields[6]
        counts[kind] += 1
        if kind == "asn":
            continue
        version = int(kind[-1])
        if version == 4:
            lo = int(ipaddress.IPv4Address(start))
            hi = lo + int(size)
            if not lo < hi <= 1 << 32:
                raise ValueError(f"NRO line {number}: invalid IPv4 range")
        else:
            lo, hi = interval(ipaddress.IPv6Network(f"{start}/{size}"))
        if registry in REGISTRIES and status in {"allocated", "assigned", "legacy"}:
            seen[version].add(registry)
        is_ru = registry in REGISTRIES and country == "RU" and status in {"allocated", "assigned", "legacy"}
        (positive if is_ru else negative)[version].append((lo, hi))
    if (header != sum(counts.values()) or counts != summaries or set(summaries) != types
            or any(seen[v] != REGISTRIES or not positive[v] for v in VERSIONS)):
        raise ValueError("Incomplete NRO report")
    return {v: list(subtract(merge(positive[v]), merge(negative[v]))) for v in VERSIONS}


def read_geoip(rows, label, version=None):
    """Parse DB-IP CSV or IP2Location DB1 CSV, rejecting overlaps and truncation."""
    result = {4: [], 6: []}
    last = {4: 0, 6: 0}
    previous_version = 4
    for number, row in enumerate(rows, 1):
        try:
            if version is None:
                start, end, country = row
                a, b = ipaddress.ip_address(start), ipaddress.ip_address(end)
                if a.version != b.version:
                    raise ValueError("mixed address families")
                v, lo, hi = a.version, int(a), int(b) + 1
            else:
                start, end, country, _name = row
                v, lo, hi = version, int(start), int(end) + 1
            if (v < previous_version or not last[v] <= lo < hi <= 1 << (32 if v == 4 else 128)
                    or (country not in {"-", ""} and not COUNTRY_CODE.fullmatch(country))):
                raise ValueError("invalid, unsorted or overlapping country range")
        except ValueError as exc:
            raise ValueError(f"{label} line {number}: {exc}") from exc
        last[v] = hi
        previous_version = v
        if country == "RU":
            result[v].append((lo, hi))
    for v in (VERSIONS if version is None else (version,)):
        # Production snapshots include the last address of each family.
        if not result[v] or last[v] != 1 << (32 if v == 4 else 128):
            raise ValueError(f"Incomplete {label} IPv{v} data")
    return {v: merge(result[v]) for v in VERSIONS}


def read_iana(lines, version):
    reader = csv.DictReader(lines)
    if not reader.fieldnames or reader.fieldnames[0] != "Address Block":
        raise ValueError(f"Invalid IANA IPv{version} registry header")
    rows = list(reader)
    if len(rows) < 20:
        raise ValueError(f"Incomplete IANA IPv{version} registry")
    blocks = [network(part.strip().split()[0])
              for row in rows for part in row["Address Block"].split(",")]
    if any(n.version != version for n in blocks):
        raise ValueError(f"Unexpected address family in IANA IPv{version} registry")
    return [interval(n) for n in blocks]


def apply_confirmed_exceptions(agreed, approved, denied, version):
    """Union reviewed Russian ranges, then apply all hard exclusions."""
    confirmed = [interval(net) for net in approved if net.version == version]
    return list(subtract(merge([*agreed, *confirmed]), merge(denied)))


def load_policy(directory, exclusions, today, approved=()):
    dbip_file = next((directory / f"dbip-country-lite-{month}.csv.gz"
                      for month in dbip_months(today)
                      if (directory / f"dbip-country-lite-{month}.csv.gz").is_file()), None)
    if dbip_file is None:
        raise ValueError("Missing current DB-IP Country Lite snapshot")
    print(f"DB-IP: snapshot={dbip_file.name.removeprefix('dbip-country-lite-').removesuffix('.csv.gz')}")
    for path in [*(directory / name for name in SOURCES), dbip_file]:
        with path.open("rb") as binary:
            print(f"{path.name}: sha256={hashlib.file_digest(binary, 'sha256').hexdigest()}")
    with (directory / "nro.txt").open(encoding="ascii") as lines:
        nro = read_nro(lines, today)
    with gzip.open(dbip_file, "rt", encoding="ascii", newline="") as lines:
        dbip = read_geoip(csv.reader(lines), "DB-IP")
    policy, ip2loc_dates = {}, set()
    for version in VERSIONS:
        with zipfile.ZipFile(directory / f"ip2loc{version}.zip") as archive:
            name = "IP2LOCATION-LITE-DB1" + (".IPV6" if version == 6 else "") + ".CSV"
            stamp = date(*archive.getinfo(name).date_time[:3])
            check_date(f"IP2Location IPv{version}", stamp, today, 21)
            ip2loc_dates.add(stamp)
            with io.TextIOWrapper(archive.open(name), encoding="utf-8-sig", newline="") as lines:
                ip2loc = read_geoip(csv.reader(lines), "IP2Location", version)
        with (directory / f"iana{version}.csv").open(encoding="utf-8-sig", newline="") as lines:
            denied = read_iana(lines, version)
        agreed = list(intersect(list(intersect(nro[version], dbip[version])), ip2loc[version]))
        denied.extend(interval(n) for n in exclusions if n.version == version)
        if version == 4:
            denied.append(interval(network("224.0.0.0/4")))  # Multicast.
        else:
            # Only IPv6 global unicast space currently allocated by IANA.
            denied.extend(interval(network(n)) for n in ("::/3", "4000::/2", "8000::/1"))
        policy[version] = apply_confirmed_exceptions(agreed, approved, denied, version)
        if not policy[version]:
            raise ValueError(f"No confirmed IPv{version} addresses after intersection")
    if len(ip2loc_dates) != 1:
        raise ValueError("IP2Location IPv4 and IPv6 releases have different dates")
    return policy


def utc_today():
    return datetime.now(timezone.utc).date()
