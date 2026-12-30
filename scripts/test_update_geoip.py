"""Regression tests for the publication policy (no external network required)."""
import csv
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

import ru_ip_policy as policy
import update_geoip as updater


class IntervalTests(unittest.TestCase):
    def test_intersection_excludes_the_hole_between_confirmed_addresses(self):
        both = list(policy.intersect([(0, 256)], [(0, 64), (128, 256)]))
        self.assertEqual(both, [(0, 64), (128, 256)])
        self.assertEqual(list(policy.subtract(both, [(32, 192)])), [(0, 32), (192, 256)])
        self.assertEqual(policy.merge([(0, 4), (4, 8), (9, 10)]), [(0, 8), (9, 10)])

    def test_ipv6_can_end_at_last_address(self):
        net = policy.network("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
        self.assertEqual(list(policy.cidrs(6, [policy.interval(net)])), [net])

    def test_geoip_source_rejects_bad_order_overlaps_and_truncation(self):
        for lines in (
            "1,3,RU,Russia\n3,4,US,United States\n",
            "9,1,RU,Russia\n",
            "1,3,RU,Russia\n",
        ):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                policy.read_geoip(csv.reader(lines.splitlines()), "test", 4)

    def test_snapshot_date_validation(self):
        with self.assertRaisesRegex(ValueError, "outside the allowed age"):
            policy.check_date("NRO", date(2026, 11, 30), date(2026, 12, 5), 3)


class ConfirmedExceptionTests(unittest.TestCase):
    def test_confirmed_range_is_added_but_denials_take_precedence(self):
        net = policy.network("93.171.80.0/20")
        denied = policy.interval(policy.network("93.171.84.0/24"))
        ranges = policy.apply_confirmed_exceptions([], [net], [denied], 4)
        self.assertEqual(list(policy.cidrs(4, ranges)), [
            policy.network("93.171.80.0/22"),
            policy.network("93.171.85.0/24"),
            policy.network("93.171.86.0/23"),
            policy.network("93.171.88.0/21"),
        ])
        self.assertEqual(policy.apply_confirmed_exceptions([], [net], [], 6), [])

    def test_exception_requires_reviewed_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "geoip").mkdir()
            path = root / "geoip/confirmed-exceptions.json"
            evidence = {
                "country": "RU", "organization": "Example ISP", "asn": 41575,
                "reviewed_on": "2026-12-30", "reason": "Registry and routing review",
                "sources": ["https://example.com/registry", "https://example.org/bgp"],
            }
            def write(record):
                path.write_text(json.dumps({"93.171.80.0/20": record}), encoding="utf-8")
            today = date(2026, 12, 30)
            write(evidence)
            self.assertEqual(updater.confirmed_exceptions(root, today),
                             [policy.network("93.171.80.0/20")])
            for changes in ({"country": "CZ"}, {"reviewed_on": "2026-12-31"},
                            {"sources": ["https://example.com/a", "https://example.com/b"]},
                            {"sources": ["http://example.com/a", "https://example.org/b"]},
                            {"reason": ""}, {"asn": True}):
                with self.subTest(changes=changes):
                    write({**evidence, **changes})
                    with self.assertRaises(ValueError):
                        updater.confirmed_exceptions(root, today)


class RuleValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "rules.json"
        networks = {
            4: ["45.0.0.0/26", "45.0.0.128/25"],
            6: ["2a00::/34", "2a00:0:8000::/33"],
        }
        self.allowed = {v: [policy.interval(policy.network(n)) for n in values]
                        for v, values in networks.items()}

    def validate(self, rules, kind="geosite"):
        self.path.write_text(json.dumps({"version": 1, "rules": rules}), encoding="utf-8")
        return updater.validate(self.path, kind, self.allowed)

    def test_both_endpoints_ru_but_middle_is_unconfirmed(self):
        for prefix in ("45.0.0.0/24", "2a00::/32"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, "not entirely"):
                self.validate([{"ip_cidr": prefix}])

    def test_malformed_and_nonpublic_addresses_are_rejected(self):
        for value in ("45.0.0.1/26", "45.0.0.0/255.255.255.0", "999.0.0.0/24",
                      "127.0.0.1", "2001:db8::/32", "::ffff:45.0.0.1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.validate([{"ip_cidr": value}])

    def test_nested_and_interface_addresses_are_validated(self):
        for fields in ({"source_ip_cidr": "8.8.8.8"}, {"default_interface_address": "fc00::/7"},
                       {"network_interface_address": {"wifi": "192.168.0.0/16"}},
                       {"domain": "8.8.8.8."}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "not entirely"):
                self.validate([{"type": "logical", "mode": "and", "rules": [
                    {"domain": "example.ru"}, fields,
                ]}])

    def test_reject_inversion_around_ip_selector(self):
        with self.assertRaisesRegex(ValueError, "inverted IP"):
            self.validate([{"type": "logical", "mode": "and", "invert": True, "rules": [
                {"domain": "example.ru"}, {"ip_cidr": "45.0.0.0/26"},
            ]}])

    def test_reject_duplicate_and_more_specific_entries(self):
        with self.assertRaisesRegex(ValueError, "duplicate or overlapping"):
            self.validate([{"ip_cidr": ["45.0.0.0/26", "45.0.0.1", "2a00::/34"]}], "geoip")

    def test_canonicalize_confirmed_ranges_and_legacy_domain_suffixes(self):
        data, counts = self.validate([{
            "domain_suffix": [".ru", "ru", ".su"],
            "ip_cidr": ["45.0.0.0/27", "45.0.0.32/27", "2a00::1"],
        }])
        self.assertEqual(counts, {4: 2, 6: 1})
        self.assertEqual(data["rules"], [{
            "domain_suffix": [".su", "ru"],
            "ip_cidr": ["45.0.0.0/26", "2a00::1/128"],
        }])

    def test_geoip_disallows_non_ip_matches_and_requires_both_families(self):
        for rule in ({"ip_cidr": "45.0.0.0/26"},
                     {"ip_cidr": ["45.0.0.0/26", "2a00::/34"], "domain": "example.ru"}):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.validate([rule], "geoip")
