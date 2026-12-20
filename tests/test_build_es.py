import ast
import configparser
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest

from tools import build_es


class BuildTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.package = self.root / "package"
        for name in (build_es.BASE, "globalConfig.json"):
            shutil.copyfile(build_es.ROOT / name, self.root / name)
        for name in build_es.OVERLAY:
            dest = self.package / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(build_es.ROOT / "package" / name, dest)

    def test_release(self):
        output = build_es.build(self.root)
        self.assertEqual(output, self.root / "dist/misp42splunk-6.1.1.tgz")
        original = output.read_bytes()
        for name in ("local/passwords.conf", "metadata/local.meta", "bin/extra.py",
                     "lib/extra.py", "lookups/unrelated.csv"):
            extra = self.package / name
            extra.parent.mkdir(exist_ok=True)
            extra.write_text("must not be packaged")
        self.assertEqual(build_es.build(self.root).read_bytes(), original)
        with tarfile.open(output) as tar:
            def read(name):
                return tar.extractfile(f"misp42splunk/{name}").read()

            names = tar.getnames()
            self.assertEqual(names[0], "misp42splunk")
            self.assertEqual(len(names), len(set(names)))
            for entry in tar:
                self.assertTrue(entry.isdir() or entry.isfile())
                parts = Path(entry.name).parts
                self.assertEqual(parts[0], "misp42splunk")
                self.assertFalse({"..", "local", "__pycache__"}.intersection(parts))
            for name in build_es.OVERLAY:
                if name not in build_es.LOOKUP_HEADERS:
                    self.assertEqual(read(name), (self.package / name).read_bytes(), name)
            inputs = configparser.ConfigParser(interpolation=None)
            inputs.read_string(read("default/inputs.conf").decode())
            self.assertEqual(len(build_es.LOOKUP_HEADERS), 5)
            for name, header in build_es.LOOKUP_HEADERS.items():
                self.assertEqual(read(name), header + b"\n")
                lookup = Path(name).stem
                source = inputs["threatlist://" + lookup]
                self.assertEqual(source["url"], "lookup://" + lookup)
                self.assertTrue(source.getboolean("disabled"))
            for name in (
                "lib/splunklib/searchcommands/__init__.py",
                "lib/splunk_sdk-3.0.1.dist-info/METADATA",
                "lib/splunktaucclib-8.2.0.dist-info/METADATA",
                "lib/solnlib-7.0.0.dist-info/METADATA",
                "default/restmap.conf",
                "bin/misp42splunk_rh_instances.py",
                "appserver/static/js/build/entry_page.js",
            ):
                self.assertTrue(read(name))

            commands = configparser.ConfigParser()
            commands.read_string(read("default/commands.conf").decode())
            self.assertEqual(commands["mispgetioc"]["python.required"], "3.13")
            self.assertEqual(commands["mispessync"]["filename"], "mispessync.py")
            for command in commands.sections():
                self.assertTrue(read("bin/" + commands[command]["filename"]))

            config = configparser.ConfigParser()
            config.read_string(read("default/app.conf").decode())
            self.assertEqual(config["package"]["id"], "misp42splunk")
            self.assertFalse(config.getboolean("package", "check_for_updates"))
            self.assertGreater(config.getint("install", "build"), 1791251406)
            self.assertEqual(config["launcher"]["version"], "6.1.1")
            self.assertEqual(config["id"]["version"], "6.1.1")
            self.assertEqual(read("VERSION").splitlines(), [b"6.1.1", b"6.1.1"])
            self.assertEqual(json.loads(read("app.manifest"))["info"]["id"]["version"], "6.1.1")
            self.assertEqual(json.loads(read("appserver/static/openapi.json"))["info"]["version"], "6.1.1")
            meta = json.loads(read("appserver/static/js/build/globalConfig.json"))["meta"]
            self.assertEqual(meta["version"], "6.1.1")
            self.assertEqual(meta["_uccVersion"], "6.6.0")

    def test_enterprise_security_tab(self):
        files = build_es.release_files(self.root)
        name = "enterprise_security"
        expected = {
            "instances": "default_misp", "retention_days": 30, "weight": 60,
            "types": "", "tags": "", "not_tags": "", "orgs": "", "threat_level_id": "",
            "decaying_model": "", "decay_score_threshold": "", "extra_filters": "",
        }
        ui = json.loads(files["appserver/static/js/build/globalConfig.json"])
        tabs = ui["pages"]["configuration"]["tabs"]
        self.assertEqual([t["name"] for t in tabs],
                         ["instances", "proxy", "global_settings", name, "logging"])
        fields = tabs[-2]["entity"]
        self.assertEqual({f["field"]: f["defaultValue"] for f in fields}, expected)
        self.assertTrue(all(f["type"] == "text" and not f.get("encrypted") for f in fields))
        for path, values in (
            ("default/misp42splunk_settings.conf", {k: str(v) for k, v in expected.items()}),
            ("README/misp42splunk_settings.conf.spec", dict.fromkeys(expected, "")),
        ):
            settings = configparser.ConfigParser()
            settings.read_string(files[path].decode())
            self.assertEqual(dict(settings[name]), values)

        # Inspect the generated REST handler without importing Splunk admin modules.
        handler = ast.parse(files["bin/misp42splunk_rh_settings.py"])
        assignments = {n.targets[0].id: n.value for n in handler.body if isinstance(n, ast.Assign)}
        parameters = assignments["fields_enterprise_security"].elts
        self.assertEqual([n.args[0].value for n in parameters], list(expected))
        for field in parameters:
            kwargs = {k.arg: k.value for k in field.keywords}
            self.assertFalse(kwargs["encrypted"].value)
            self.assertEqual(kwargs["default"].value, expected[field.args[0].value])
        models = next(k.value for k in assignments["endpoint"].keywords if k.arg == "models")
        self.assertIn("model_enterprise_security", [m.id for m in models.elts])
        api = json.loads(files["appserver/static/openapi.json"])
        self.assertIn("/misp42splunk_settings/enterprise_security", api["paths"])
        for suffix in ("", "_without_name"):
            self.assertEqual(set(api["components"]["schemas"][name + suffix]["properties"]),
                             set(expected))

    def test_tampered_base(self):
        (self.root / build_es.BASE).write_bytes(b"unexpected archive")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            build_es.build(self.root)

    def test_refuse_populated_or_malformed_lookups(self):
        for name, header in build_es.LOOKUP_HEADERS.items():
            path = self.package / name
            for data in (header + b"\r\nexample,example,1\r\n", b"description,unexpected,weight\n"):
                with self.subTest(name=name, data=data):
                    path.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, "header-only lookup"):
                        build_es.build(self.root)
                    self.assertFalse((self.root / "dist").exists())
            path.write_bytes(header + b"\n")

    def test_symlink_in_package(self):
        path = self.package / "bin/misp_es.py"
        path.unlink()
        path.symlink_to(self.package / "README.txt")
        with self.assertRaisesRegex(ValueError, "regular source file"):
            build_es.build(self.root)

    def test_ucc_source_change_requires_rebuild(self):
        source = self.root / "globalConfig.json"
        config = json.loads(source.read_text())
        config["pages"] = {}
        source.write_text(json.dumps(config))
        with self.assertRaisesRegex(ValueError, "regenerate"):
            build_es.build(self.root)


if __name__ == "__main__":
    unittest.main()
