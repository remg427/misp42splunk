#!/usr/bin/env python3
"""Build the MISP42 ES fork offline using the bundled, generated UCC runtime."""

import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
APP = "misp42splunk"
VERSION = "6.1.1"
BUILD = 1797724800  # 2026-12-20 UTC, matching the release date in app.manifest.
BASE = "misp42splunk-6.1.0.tgz"
BASE_SHA256 = "2facd9145a48554694b81a82b1eb8a3d0f69b48370340f4653a55d786b851dc3"

# These lookups may contain live intelligence after deployment.
LOOKUP_HEADERS = {
    "lookups/misp42_es_ip_intel.csv": b"description,ip,weight",
    "lookups/misp42_es_domain_intel.csv": b"description,domain,weight",
    "lookups/misp42_es_http_intel.csv": b"description,http_referrer,http_user_agent,url,weight",
    "lookups/misp42_es_file_intel.csv": b"description,file_hash,file_name,weight",
    "lookups/misp42_es_email_intel.csv": b"description,src_user,subject,weight",
}

# Only overlay reviewed source files from the ES branch.
# Never copy a working tree or a live Splunk installation into a release.
OVERLAY = (
    "README.txt",
    "app.manifest",
    "bin/misp_common.py",
    "bin/misp_es.py",
    "bin/mispessync.py",
    "bin/mispgetioc.py",
    "default/collections.conf",
    "default/commands.conf",
    "default/data/ui/nav/default.xml",
    "default/data/ui/views/misp_es.xml",
    "default/data/ui/views/mispgetioc.xml",
    "default/inputs.conf",
    "default/macros.conf",
    "default/savedsearches.conf",
    "default/searchbnf.conf",
    "default/transforms.conf",
    *LOOKUP_HEADERS,
    "metadata/default.meta",
)


def add_es_settings(files, tab):
    """Apply the UCC 6.6.0 settings delta offline for the pinned text-only tab."""
    ui_path = "appserver/static/js/build/globalConfig.json"
    ui = json.loads(files[ui_path])
    ui["meta"]["version"] = VERSION
    ui["pages"]["configuration"]["tabs"].insert(-1, tab)
    files[ui_path] = json.dumps(ui, indent=4).encode()

    fields = tab["entity"]
    defaults = {item["field"]: item["defaultValue"] for item in fields}
    for path, values in (
        ("default/misp42splunk_settings.conf", defaults),
        ("README/misp42splunk_settings.conf.spec", dict.fromkeys(sorted(defaults), "")),
    ):
        stanza = "[enterprise_security]\n" + "".join(f"{k} = {v}\n" for k, v in values.items())
        files[path] = files[path].replace(b"[logging]", stanza.encode() + b"\n[logging]")

    # Match the generated RestModel, leaving the built-in proxy and logging models intact.
    handler = "bin/misp42splunk_rh_settings.py"
    model = ["fields_enterprise_security = ["]
    for item in fields:
        rule, = item["validators"]
        if rule["type"] == "number":
            low, high = rule["range"]
            check = f"validator.Number(max_val={high!r}, min_val={low!r}, is_int=True)"
        elif rule["type"] == "regex":
            check = f"validator.Pattern(regex={rule['pattern']!r})"
        else:
            raise ValueError("Unsupported ES settings validator")
        model.append(
            f"    field.RestField({item['field']!r}, required={item.get('required', False)!r}, "
            f"encrypted=False, default={item['defaultValue']!r}, validator={check}),"
        )
    model.append("]\nmodel_enterprise_security = RestModel(fields_enterprise_security, name='enterprise_security')")
    files[handler] = (
        files[handler]
        .replace(b"fields_logging = [", "\n".join(model).encode() + b"\n\n\nfields_logging = [")
        .replace(b"        model_logging", b"        model_enterprise_security,\n        model_logging")
    )

    api_path = "appserver/static/openapi.json"
    api = json.loads(files[api_path])
    api["info"]["version"] = VERSION
    for suffix in ("", "_without_name"):
        api["components"]["schemas"]["enterprise_security" + suffix] = {
            "type": "object", "properties": {k: {"type": "string"} for k in defaults}
        }
    template = json.dumps(api["paths"]["/misp42splunk_settings/global_settings"])
    api["paths"]["/misp42splunk_settings/enterprise_security"] = json.loads(
        template.replace("global_settings", "enterprise_security")
    )
    files[api_path] = json.dumps(api, indent=4).encode()


def release_files(root):
    base = (root / BASE).read_bytes()
    if hashlib.sha256(base).hexdigest() != BASE_SHA256:
        raise ValueError(f"Unexpected SHA-256 for {BASE}")

    # The pinned tarball supplies all UCC-generated assets and dependencies.
    # Read regular files in memory, without extracting anything to disk.
    with tarfile.open(fileobj=io.BytesIO(base), mode="r:gz") as archive:
        files = {
            entry.name.removeprefix(APP + "/"): archive.extractfile(entry).read()
            for entry in archive if entry.isfile()
        }
    for name in OVERLAY:
        path = root / "package" / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"Expected a regular source file: {path}")
        if name in LOOKUP_HEADERS:
            header = LOOKUP_HEADERS[name]
            with path.open("rb") as source:
                # Read at most a header, CRLF and one extra byte to detect data.
                if source.read(len(header) + 3).splitlines() != [header]:
                    raise ValueError(f"Expected a header-only lookup: {name}")
            files[name] = header + b"\n"
        else:
            files[name] = path.read_bytes()

    app_id = json.loads(files["app.manifest"])["info"]["id"]
    config = json.loads((root / "globalConfig.json").read_bytes())
    config_version = config["meta"].pop("version")
    if (app_id["name"], app_id["version"]) != (APP, VERSION) or config_version != VERSION:
        raise ValueError("Check app.manifest and globalConfig.json release metadata")
    # Only use the reviewed schema validated with ucc-gen 6.6.0.
    digest = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
    if digest != "331815ddb94b40a427a4c6cf5c1729f96a433da44a7cc9335ffed6ceb4b1c2b8":
        raise ValueError("globalConfig.json changed: regenerate the UCC runtime")
    add_es_settings(files, config["pages"]["configuration"]["tabs"][-2])

    files["VERSION"] = f"{VERSION}\n{VERSION}".encode()
    files["default/app.conf"] = (
        files["default/app.conf"]
        .replace(b"version = 6.1.0", f"version = {VERSION}".encode())
        .replace(b"build = 1791251406", f"build = {BUILD}".encode())
        .replace(b"check_for_updates = true", b"check_for_updates = false")
    )
    return files


def build(root=ROOT):
    root = root.resolve()
    files = release_files(root)
    dist = root / "dist"
    if dist.is_symlink():
        raise ValueError("Refusing to write through a dist symlink")
    dist.mkdir(exist_ok=True)
    output = dist / f"{APP}-{VERSION}.tgz"
    # Keep tar metadata, ordering and gzip timestamps independent of the host.
    with tempfile.TemporaryDirectory(dir=dist) as work:
        staging = Path(work) / output.name
        with staging.open("wb") as stream, gzip.GzipFile(
            filename="", fileobj=stream, mode="wb", compresslevel=9, mtime=0
        ) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
            folders = {p for name in files for p in (PurePosixPath(APP) / name).parents if p.parts}
            for folder in sorted(folders):
                entry = tarfile.TarInfo(folder.as_posix())
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                entry.mtime = BUILD
                archive.addfile(entry)
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(f"{APP}/{name}")
                entry.mtime = BUILD
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        staging.replace(output)
    return output


if __name__ == "__main__":
    package = build()
    print(f"{hashlib.sha256(package.read_bytes()).hexdigest()}  {package}")
