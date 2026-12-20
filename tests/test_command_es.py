"""Exercise mispgetioc with the bundled Splunk SDK and an offline MISP transport."""

from contextlib import ExitStack
import hashlib
import json
import logging
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch, sentinel
import warnings
import zipfile

from tools import build_es


IP = {
    "id": "123", "event_id": "42", "object_id": "0",
    "uuid": "f70e1261-2be2-4e8f-aad9-784665aadc10",
    "event_uuid": "71e19198-5ec1-42b4-9f2d-942fbeff2438",
    "type": "ip-dst", "value": "192.0.2.10", "timestamp": "1741719232",
    "to_ids": True, "deleted": False,
}


def page(*attributes):
    return {"response": {"Attribute": list(attributes)}}


class CommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        # Import the pinned runtime without installing it or unpacking the app.
        archive = build_es.ROOT / build_es.BASE
        if hashlib.sha256(archive.read_bytes()).hexdigest() != build_es.BASE_SHA256:
            raise ValueError("Unexpected SDK archive")
        runtime = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "lib.zip"
        with tarfile.open(archive) as tar, zipfile.ZipFile(runtime, "w") as sdk:
            prefix = "misp42splunk/lib/"
            for entry in tar:
                if entry.isfile() and entry.name.startswith(prefix) and entry.name.endswith(".py"):
                    sdk.writestr(entry.name.removeprefix(prefix), tar.extractfile(entry).read())

        # Isolate the app's path setup and the SDK from upstream conftest.py stubs.
        stack.enter_context(warnings.catch_warnings())
        stack.enter_context(patch.object(logging.root, "handlers", list(logging.root.handlers)))
        paths = [str(build_es.ROOT / "package/bin"), str(runtime), *sys.path]
        stack.enter_context(patch.object(sys, "path", paths))
        stack.enter_context(patch.dict(sys.modules))
        isolated = {"splunklib", "mispgetioc", "mispessync", "misp_common", "misp42splunk_declare", "urllib3"}
        for name in list(sys.modules):
            if name.partition(".")[0] in isolated:
                del sys.modules[name]
        import mispgetioc
        import mispessync
        import misp_common
        from splunklib.searchcommands.internals import CommandLineParser

        cls.module = mispgetioc
        cls.sync = mispessync
        cls.common = misp_common
        cls.parser = CommandLineParser

    def generate(self, *pages, output="es", total=None, skipped_page=None, **settings):
        command = self.module.MispGetIocCommand()
        self.parser.parse(command, ["misp_instance=misp", "last=30d", f"output={output}"])
        command._service = SimpleNamespace(storage_passwords=sentinel.storage)
        command._record_writer = SimpleNamespace(custom_fields=set())
        if total is None:
            total = sum(len(p.get("response", {}).get("Attribute", [])) for p in pages)
        responses = iter(pages)
        self.requests = []

        def request(helper, connection, method, url, body, config, headers_out=None):
            self.assertEqual((method, url), ("POST", "https://misp.invalid/attributes/restSearch"))
            if body["returnFormat"] == "count":
                return total, len(str(total))
            self.requests.append(body.copy())  # iter_attribute_pages mutates this dict
            if body["page"] == skipped_page:
                headers_out["X-Skipped-Elements-Count"] = "1000"
            data = next(responses)
            return data, len(json.dumps(data))

        config = {
            "misp_url": "https://misp.invalid", "host": "misp.invalid", "prefix": "misp_",
            "enable_limit_logging": False, "progress_log_interval": 10,
            "max_response_size_mb": 10, "max_output_size_mb": 10, **settings,
        }
        with patch.object(command, "set_log_level"), \
                patch.object(self.module, "prepare_config", return_value=config) as prepare, \
                patch.object(self.module, "urllib_init_pool", return_value=(sentinel.pool, None)), \
                patch.object(self.common, "urllib_request", request):
            yield from command.generate()
        prepare.assert_called_once_with(command, "misp42splunk", "misp", sentinel.storage)

    def test_paginated_es_snapshot(self):
        row, = self.generate(page(IP), page())
        self.assertEqual([body["page"] for body in self.requests], [1, 2])
        for body in self.requests:
            self.assertGreater(body["limit"], 0)
            self.assertEqual(body["last"], "30d")
            for key in ("published", "to_ids", "enforceWarninglist"):
                self.assertIs(body[key], True)
            for key in ("deleted", "includeSightings"):
                self.assertIs(body[key], False)
        self.assertEqual(row["ioc_type"], "ip")
        self.assertEqual(row["ioc_value"], IP["value"])
        self.assertEqual(row["misp_event_id"], IP["event_id"])
        self.assertEqual(row["misp_attribute_uuid"], IP["uuid"])
        self.assertEqual(row["misp_instance"], "misp")
        self.assertGreater(int(row["refreshed_at"]), 0)

    def test_empty_snapshot(self):
        row, = self.generate(page())
        self.assertEqual(row["ioc_type"], "empty")

    def test_warninglisted_page_is_not_end_of_feed(self):
        row, = self.generate(page(), page(IP), page(), skipped_page=1)
        self.assertEqual(row["ioc_value"], IP["value"])

    def test_credentials_are_scoped_to_app_and_exact_instance(self):
        service = Mock()
        service.get.return_value.status = 200
        data = {"feed": {"entry": {"title": "misp", "content": {
            "misp_url": "https://misp.invalid", "misp_use_proxy": "1"}}}}

        def credential(app, name, key):
            return SimpleNamespace(access={"app": app}, content={
                "username": name + "``splunk_cred_sep``1", "clear_password": json.dumps({"misp_key": key})})

        credentials = [credential("misp42splunk", "misp", "test-one"),
                       credential("misp42splunk", "partner_misp", "test-two"),
                       credential("another_app", "misp", "test-three")]
        helper = SimpleNamespace(service=service, log_debug=Mock(), log_info=Mock(), log_error=Mock())
        with patch.object(self.common.splunklib.data, "load", return_value=data), \
                patch.object(self.common, "stanza_content", return_value={
                    "proxy_hostname": "proxy.invalid", "proxy_port": "9999"}):
            config = self.common.prepare_config(helper, "misp42splunk", "misp", credentials)
            self.assertEqual(config["misp_key"], "test-one")
            self.assertEqual(config["proxy_url"], "http://proxy.invalid:9999")

    def test_upstream_samples_exclude_non_ids_attributes(self):
        samples = build_es.ROOT / "samples_misp_restSearch"
        for version in ("2.4", "2.5"):
            with self.subTest(version=version):
                sample = samples / f"attributes_restSearch_{version}_events.json"
                row, = self.generate(json.loads(sample.read_bytes()), page(IP), page())
                self.assertEqual(row["ioc_value"], IP["value"])

    def test_failed_second_page_never_emits_partial_results(self):
        results = self.generate(page(IP), {"_raw": "MISP request failed"})
        with self.assertRaisesRegex(ValueError, "Incomplete MISP response"):
            next(results)
        self.assertEqual([body["page"] for body in self.requests], [1, 2])

    def test_response_limit_aborts_before_first_record(self):
        with self.assertLogs("MispGetIocCommand", level="WARNING"):
            with self.assertRaisesRegex(ValueError, "Size limit reached"):
                next(self.generate(page(IP), page(), max_response_size_mb=0.0001))

    def test_output_limits_abort_before_first_record(self):
        with self.assertRaisesRegex(ValueError, "output size limit"):
            next(self.generate(page(IP), page(), max_output_size_mb=0.0001))
        # A composite attribute produces two rows. A late stop must not leak the first.
        pair = dict(IP, type="domain|ip", value="example.org|192.0.2.10")
        with patch.object(self.common, "MAX_OUTPUT_ROWS", 2):
            with self.assertRaisesRegex(ValueError, "output row limit"):
                next(self.generate(page(pair), page()))

    def test_field_truncation_aborts_before_first_record(self):
        with patch.object(self.common, "MAX_FIELD_SIZE", 180):
            with self.assertLogs("MispGetIocCommand", level="ERROR"):
                with self.assertRaisesRegex(ValueError, "oversize field"):
                    next(self.generate(page(IP), page()))

    def test_page_limit_aborts_before_first_record(self):
        with patch.object(self.common, "MAX_PAGINATION_PAGES", 1):
            with self.assertRaisesRegex(ValueError, "pagination limit"):
                next(self.generate(page(IP), page()))

    def test_invalid_or_mismatched_count_aborts_before_first_record(self):
        for total in (-1, 0, 2):
            with self.subTest(total=total):
                with self.assertRaisesRegex(ValueError, "Incomplete MISP response"):
                    next(self.generate(page(IP), page(), total=total))

    def test_original_json_output(self):
        row, = self.generate(page(IP), page(), output="json")
        self.assertEqual(json.loads(row["_raw"]), dict(IP, misp_mispgetioc_message="matched=1"))
        self.assertEqual(row["_time"], int(IP["timestamp"]))
        self.assertNotIn("ioc_type", row)
        self.assertNotIn("to_ids", self.requests[0])
        self.assertIs(self.requests[0]["includeSightings"], True)

    def run_sync(self, payloads, options=None):
        command = self.sync.MispEsSyncCommand()
        self.parser.parse(command, options or [])
        command._service = SimpleNamespace(storage_passwords=sentinel.storage)
        command._record_writer = SimpleNamespace(custom_fields=set())
        settings = {"instances": ", ".join(payloads), "weight": "70", "retention_days": "14"}
        self.requests = []

        def prepare(helper, app, name, storage):
            self.assertEqual((app, storage), ("misp42splunk", sentinel.storage))
            return {"misp_url": f"https://{name}.example.org", "enable_limit_logging": False,
                    "progress_log_interval": 10, "max_response_size_mb": 10, "max_output_size_mb": 10}

        def request(helper, connection, method, url, body, config, headers_out=None):
            self.requests.append(body.copy())
            payload = payloads[url.split("/")[2].split(".")[0]]
            if body["returnFormat"] == "count":
                return len(payload.get("response", {}).get("Attribute", [])), 1
            return (payload if body["page"] == 1 else page()), 100

        with patch.object(self.sync, "stanza_content", return_value=settings), \
                patch.object(self.sync, "prepare_config", prepare), \
                patch.object(self.sync, "urllib_init_pool", return_value=(Mock(), None)), \
                patch.object(self.common, "urllib_request", request):
            yield from command.generate()

    def test_multi_instance_sync(self):
        newer = dict(IP, timestamp="1741719233", event_id="90")
        row, = self.run_sync({"first": page(IP), "second": page(newer)})
        self.assertEqual(row["misp_instance"], "second")
        self.assertEqual(row["misp_event_url"], "https://second.example.org/events/view/90")
        self.assertEqual(int(row["source_count"]), 2)
        self.assertEqual(int(row["weight"]), 70)
        for body in self.requests:
            self.assertAlmostEqual(body["last"], int(row["refreshed_at"]) - 14 * 86400, delta=2)
            self.assertNotIn("timestamp", body)

    def test_one_failed_instance_blocks_all_writes(self):
        with self.assertRaisesRegex(ValueError, "Incomplete MISP response"):
            next(self.run_sync({"first": page(IP), "second": {"_raw": "error"}}))

    def test_empty_delta_never_clears_full_snapshot(self):
        self.assertEqual(list(self.run_sync({"one": page()}, ["changed_since=1h"])), [])
        for body in self.requests:
            self.assertEqual(body["timestamp"] - body["last"], 14 * 86400 - 3600)
        empty, = self.run_sync({"one": page()})
        self.assertEqual(empty["ioc_type"], "empty")

    def test_settings_and_reserved_filters(self):
        config = {"instances": "one, two,one", "weight": "50", "retention_days": "10",
                  "tags": "tlp:clear,tlp:green", "not_tags": "tlp:red", "orgs": "org1,org2",
                  "types": "domain,filename|sha256", "threat_level_id": "2",
                  "decaying_model": "3", "decay_score_threshold": 0,
                  "extra_filters": '{"category":"Network activity"}'}
        names, weight, body = self.sync.sync_settings(config)
        self.assertEqual((names, weight), (["one", "two"], 50))
        self.assertEqual(body["tags"], {"OR": ["tlp:clear", "tlp:green"], "NOT": ["tlp:red"]})
        self.assertEqual(body["type"]["OR"], ["domain", "filename|sha256"])
        self.assertEqual(body["org"]["OR"], ["org1", "org2"])
        self.assertTrue(body["excludeDecayed"])
        self.assertEqual(body["modelOverrides"], {"threshold": 0})
        self.assertEqual(body["category"], "Network activity")
        for override in [{"instances": ""}, {"types": "unknown"}, {"weight": 101},
                         {"decaying_model": ""}, {"extra_filters": '{"to_ids":false}'}]:
            with self.assertRaises(ValueError):
                self.sync.sync_settings(dict(config, **override))


if __name__ == "__main__":
    unittest.main()
