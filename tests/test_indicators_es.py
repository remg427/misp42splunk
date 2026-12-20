"""Projection, eligibility and deduplication independent of Splunk."""

import json
from pathlib import Path
import unittest
from uuid import UUID

from package.bin.misp_es import ES_TYPES, configure_es_request, es_snapshot, indicators, merge_es_rows


def attribute(number, **fields):
    return {
        "type": "domain", "value": "example.org",
        "uuid": str(UUID(int=number)), "event_id": str(number),
        "timestamp": str(number), "to_ids": True, **fields,
    }


class IndicatorTests(unittest.TestCase):
    def test_request_overrides_unsafe_filters_but_keeps_scope(self):
        body = {"published": False, "deleted": True, "to_ids": False, "last": "7d",
                "enforceWarninglist": False, "tags": {"OR": ["distribution:internal"]}}
        config = {"page": 0, "limit": 200, "include_sightings": True}
        configure_es_request(body, config)
        self.assertTrue(body["published"] and body["to_ids"] and body["enforceWarninglist"])
        self.assertTrue(body["includeEventTags"] and body["includeContext"])
        self.assertFalse(body["deleted"] or config["include_sightings"])
        self.assertEqual(body["type"]["OR"], list(ES_TYPES))
        self.assertEqual(body["tags"]["OR"], ["distribution:internal"])
        self.assertEqual(body["last"], "7d")
        for page, limit in [(1, 200), (0, 0), (0, -1)]:
            with self.assertRaises(ValueError):
                configure_es_request({}, {"page": page, "limit": limit})

    def test_cim_keys(self):
        examples = [
            ("ip-dst", " 192.0.2.1 ", [("ip", "192.0.2.1")]),
            ("ip-src", "2001:0DB8:0::2", [("ip", "2001:db8::2")]),
            ("hostname", "Host.Example.Org.", [("domain", "host.example.org")]),
            ("domain|ip", "Example.Org|192.0.2.5", [("domain", "example.org"), ("ip", "192.0.2.5")]),
            ("email-src", "Alice@Example.ORG", [("email", "alice@example.org")]),
            ("url", "https://example.org/A?b=C", [("url", "https://example.org/A?b=C")]),
            ("filename", "Example.EXE", [("file_name", "Example.EXE")]),
            ("user-agent", "Example Agent/1.0", [("http_user_agent", "Example Agent/1.0")]),
            ("email-subject", "Re: Report", [("subject", "Re: Report")]),
        ]
        for algorithm, length in (("md5", 32), ("sha1", 40), ("sha256", 64), ("sha512", 128)):
            digest = "F" * length
            expected = [("file_hash", digest.lower())]
            examples.append((algorithm, digest, expected))
            examples.append(("filename|" + algorithm, "file|name|" + digest,
                             [("file_name", "file|name"), *expected]))
        for kind, raw, expected in examples:
            with self.subTest(kind=kind):
                self.assertIn(kind, ES_TYPES)
                self.assertEqual(list(indicators(kind, raw)), expected)

    def test_invalid_or_unsupported_values(self):
        for kind, raw in [
            ("ip-src", "192.0.2.0/24"), ("ip-dst", "fe80::1%en0"), ("ip-dst", "999.0.0.1"),
            ("domain|ip", "example.org|"), ("domain", "*.example.org"), ("domain", "a..b"),
            ("hostname", "a\nb"), ("md5", "G" * 32), ("sha256", "F" * 32),
            ("filename|md5", "F" * 32), ("url", "ftp://example.org"),
            ("filename|sha256", "invalid.exe|xyz"), ("email-subject", "Title\r\nBody"),
            ("url", "https://user:pass@example.org"), ("url", "https://[bad"),
            ("email-src", "missing-domain@"), ("email-dst", "test@example.org"), ("text", "x"),
        ]:
            with self.subTest(kind=kind, raw=raw):
                self.assertEqual(list(indicators(kind, raw)), [])

    def test_eligibility_and_successful_empty_marker(self):
        rows = es_snapshot([
            attribute(1, to_ids="false"), attribute(2, deleted="1"),
            attribute(3, Event={"published": "0"}), attribute(4, value=""),
            attribute(5, revoked=True), attribute(6, Event={"revoked": "1"}),
            attribute(7, decayed="true"), attribute(8, decay_score=[{"decayed": True}]),
        ], "unit")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ioc_type"], "empty")
        self.assertNotIn("misp_attribute_uuid", rows[0])

    def test_expiry_requires_explicit_model_decision(self):
        row, = es_snapshot([
            attribute(1, decay_score=[{"decayed": True}, {"decayed": False}]),
            attribute(2, decay_score=[{"score": 0}]),
            attribute(3, decay_score=[{"decayed": 1}, {"decayed": "true"}]),
        ], "unit")
        self.assertEqual(row["source_count"], 2)
        self.assertEqual(row["misp_event_id"], "2")

    def test_latest_source_and_stable_tie_breaker(self):
        attrs = [
            attribute(1, value="EXAMPLE.ORG.", to_ids="1"),
            attribute(2, type="hostname", timestamp="4"),
            attribute(3, timestamp="4", comment="private", Event={"info": "Event title"}),
        ]
        for order in [attrs, reversed(attrs)]:
            row, = es_snapshot(order, "unit")
            self.assertEqual(row["source_count"], 3)
            self.assertEqual(row["misp_event_id"], "3")
            self.assertEqual(row["misp_attribute_uuid"], attrs[2]["uuid"])
            self.assertEqual(row["misp_event_info"], "Event title")
            self.assertNotIn("private", str(row))

    def test_merge_snapshots_is_independent_of_instance_order(self):
        a = es_snapshot([attribute(1), attribute(7)], "alpha")
        b = es_snapshot([attribute(2, timestamp=7)], "beta", weight=90)
        empty = es_snapshot([], "gamma")
        for order in (a + empty + b, b + a + empty):
            merged = {}
            for row in order:
                merge_es_rows(merged, row)
            self.assertEqual(list(merged), [("domain", "example.org")])
            self.assertEqual(merged[("domain", "example.org")], dict(b[0], source_count=3))
        self.assertEqual(b[0]["source_count"], 1)

    def test_misp_25_context(self):
        samples = Path(__file__).resolve().parents[1] / "samples_misp_restSearch"
        data = json.loads((samples / "attributes_restSearch_2.5_events.json").read_bytes())
        # The sample contains only non-IDS attributes. Retain its real context.
        source = data["response"]["Attribute"][0]
        attr = dict(source, type="domain", value="example.org", to_ids=True)
        row, = es_snapshot([attr], "unit", "https://misp.example.org:8443/app/", weight=78)
        self.assertEqual(row["misp_event_uuid"], source["Event"]["uuid"])
        self.assertEqual(row["misp_event_info"], source["Event"]["info"])
        self.assertEqual(row["misp_org"], source["Event"]["Orgc"]["name"])
        self.assertEqual(row["misp_threat_level"], source["Event"]["ThreatLevel"]["name"])
        self.assertIn("tlp:clear", row["misp_tags"])
        self.assertEqual(row["misp_confidence"], "")
        self.assertEqual(row["weight"], 78)
        self.assertEqual(row["misp_event_url"], "https://misp.example.org:8443/app/events/view/118315")
        self.assertNotIn(source["comment"], str(row))

    def test_explicit_confidence_and_bounded_scalar_context(self):
        tag = {"name": 'misp:confidence-level="usually-confident"', "numerical_value": "75"}
        attr = attribute(1, Tag=tag, first_seen="2026-03-01", last_seen="2026-04-04",
                         Event={"info": "abc\n" + "x" * 1024, "Tag": [tag, {"name": "tlp:red"}]})
        row, = es_snapshot([attr], "unit")
        self.assertEqual(row["misp_tags"], tag["name"] + "; tlp:red")
        self.assertEqual(row["misp_confidence"], "75")
        self.assertEqual(row["weight"], 60)
        self.assertNotIn("\n", row["misp_event_info"])
        self.assertLessEqual(len(row["misp_event_info"]), 512)
        self.assertEqual(row["misp_first_seen"], "2026-03-01")
        self.assertEqual(row["misp_last_seen"], "2026-04-04")
        row, = es_snapshot([dict(attr, confidence=0)], "unit")
        self.assertEqual(row["misp_confidence"], "0")

    def test_event_link_excludes_credentials_and_untrusted_urls(self):
        for base_url in [None, "http://example.org", "https://user:secret@example.org/",
                         "https://example.org/?key=secret", "https://example.org/#secret",
                         "https://example.org/../../", "https://[::1]secret", "javascript:alert(1)"]:
            with self.subTest(base_url=base_url):
                row, = es_snapshot([attribute(1, event_url="https://untrusted.invalid")], "unit", base_url)
                self.assertEqual(row["misp_event_url"], "")
                self.assertNotIn("secret", str(row))

    def test_invalid_weight(self):
        for weight in (0, 101, 2.5, "invalid"):
            with self.assertRaises(ValueError):
                es_snapshot([attribute(1)], "unit", weight=weight)

    def test_duplicate_page_or_missing_id_aborts(self):
        for attrs in ([attribute(1), attribute(1)], [attribute(1, event_id="bad")]):
            with self.assertRaises(ValueError):
                es_snapshot(attrs, "unit")
