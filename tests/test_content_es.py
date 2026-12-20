"""Verify the connections between the Splunk knowledge objects and ES feeds."""

import configparser
import re
import unittest
import xml.etree.ElementTree as ET
from urllib.parse import quote

from tools.build_es import LOOKUP_HEADERS, ROOT


PACKAGE = ROOT / "package"
UI = PACKAGE / "default/data/ui"


def read_conf(path):
    conf = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    text = (PACKAGE / path).read_text(encoding="utf-8")
    conf.read_string(text.replace("\\\n", " ").replace("\n[]\n", "\n[app]\n"))
    return conf


class ContentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        searches = read_conf("default/savedsearches.conf")
        cls.jobs = {k: searches[k] for k in searches if k.startswith("MISP42 - ")}
        cls.macros = read_conf("default/macros.conf")
        cls.meta = read_conf("metadata/default.meta")
        cls.transforms = read_conf("default/transforms.conf")

    def test_schedules_and_access(self):
        self.assertEqual(len(self.jobs), 12)
        for name, job in self.jobs.items():
            with self.subTest(name=name):
                self.assertTrue(job.getboolean("disabled"))
                self.assertTrue(job.getboolean("enableSched"))
                self.assertNotIn("action.misp_alert", str(dict(job)))
                acl = self.meta["savedsearches/" + quote(name)]
                self.assertNotIn("*", acl["access"])
                self.assertEqual(acl["export"], "system" if name.endswith(" - Rule") else "none")

    def test_snapshot_schema(self):
        lookup = self.transforms["misp42_es_ioc"]
        collection = read_conf("default/collections.conf")[lookup["collection"]]
        fields = {k[6:] for k in collection if k.startswith("field.")}
        self.assertEqual(fields | {"_key"}, set(lookup["fields_list"].split(",")))
        self.assertFalse(collection.getboolean("replicate"))
        refresh = self.jobs["MISP42 - Refresh ES indicators"]["search"]
        self.assertEqual(self.macros["misp42_es_source"]["definition"], "mispessync")
        self.assertEqual(set(refresh.split("| fields ")[1].split("|")[0].split()), fields)
        self.assertIn("outputlookup append=false override_if_empty=false misp42_es_ioc", refresh)
        delta = self.jobs["MISP42 - Update changed ES indicators"]["search"]
        self.assertIn("mispessync changed_since=1h", delta)
        self.assertIn("outputlookup append=true key_field=_key override_if_empty=false", delta)
        self.assertGreater(int(self.macros["misp42_es_ttl"]["definition"]), 3600)

    def test_native_feeds(self):
        inputs = read_conf("default/inputs.conf")
        self.assertEqual(len(inputs.sections()), 5)
        feed = self.macros["misp42_es_feed"]["definition"]
        self.assertIn('`misp42_es_ttl`', feed)
        self.assertIn("weight>=1", feed)
        for family, kind, observable in [
            ("ip", "ip", "ip"), ("domain", "domain", "domain"), ("http", "url", "url"),
            ("file", "file_hash", "file_hash"), ("email", "email", "src_user"),
            ("file", "file_name", "file_name"), ("email", "subject", "subject"),
            ("http", "http_user_agent", "http_user_agent"),
        ]:
            name = f"misp42_es_{family}_intel"
            with self.subTest(name=name):
                source = inputs["threatlist://" + name]
                self.assertTrue(source.getboolean("disabled"))
                self.assertTrue(source.getboolean("is_threatintel"))
                self.assertEqual(source["url"], "lookup://" + name)
                self.assertEqual(source["type"], "threatlist")
                filename = self.transforms[name]["filename"]
                self.assertEqual(filename, name + ".csv")
                for key in ["transforms/" + name, "lookups/" + filename]:
                    self.assertEqual(self.meta[key]["export"], "system")
                    self.assertNotIn("*", self.meta[key]["access"])
                header = LOOKUP_HEADERS["lookups/" + filename].decode().replace(",", " ")
                query, = [job["search"] for job in self.jobs.values() if job["search"].endswith(filename)]
                self.assertIn("inputlookup strict=true misp42_es_ioc", query)
                self.assertIn(f'ioc_type="{kind}"', query)
                self.assertIn("`misp42_es_feed`", query)
                if family in ("ip", "domain"):
                    self.assertIn(f"{observable}=ioc_value", query)
                else:
                    self.assertIn(f'{observable}=if(ioc_type="{kind}",ioc_value,"")', query)
                self.assertIn(f"| table {header} ", query)
                self.assertIn("outputlookup append=false createinapp=true create_empty=true", query)

    def test_cim_rules_are_optional_and_read_only(self):
        match = self.macros["misp42_es_match"]["definition"]
        self.assertIn("lookup local=true misp42_es_ioc ioc_type ioc_value", match)
        self.assertIn("`misp42_es_ttl`", match)
        rules = [job for name, job in self.jobs.items() if name.endswith(" - Rule")]
        self.assertEqual(len(rules), 5)
        for job in rules:
            self.assertTrue(job.getboolean("action.correlationsearch.enabled"))
            self.assertTrue(job.getboolean("action.notable"))
            self.assertNotIn("outputlookup", job["search"])
            self.assertIn("`misp42_es_match`", job["search"])
            self.assertIn("misp_attribute_uuid", job["action.notable.param.nes_fields"])
            self.assertEqual(job["dispatch.earliest_time"], "-20m@m")
            self.assertEqual(job["dispatch.latest_time"], "-5m@m")

    def test_dashboard(self):
        self.assertIsNotNone(ET.parse(UI / "nav/default.xml").find(".//view[@name='misp_es']"))
        dashboard = ET.parse(UI / "views/misp_es.xml")
        queries = " ".join(q.text for q in dashboard.findall(".//query"))
        self.assertNotRegex(queries, r"(?i)\b(outputlookup|collect|mispgetioc|misprest)\b")
        self.assertIn("`misp42_es_ttl`", queries)
        for token in re.findall(r"\$([^$]+)\$", queries):
            self.assertTrue(token.endswith("|s"), token)
        ET.parse(UI / "views/mispgetioc.xml")
