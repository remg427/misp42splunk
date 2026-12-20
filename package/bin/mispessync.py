"""Generate one ES snapshot from the MISP42 Enterprise Security settings."""

import json
import re
import sys
import time

import misp42splunk_declare
from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch, validators
from misp_common import (
    create_limit_checker, iter_attribute_pages, logging_level, prepare_config,
    stanza_content, urllib_init_pool, validated_es_records,
)
from misp_es import ES_TYPES, configure_es_request, es_snapshot, merge_es_rows


APP = "misp42splunk"
EXTRA_FILTERS = {
    "category", "eventid", "eventinfo", "value", "uuid", "first_seen", "last_seen",
    "sharinggroup", "attribute_timestamp", "object_relation",
}


def _csv(settings, field):
    values = (part.strip() for part in str(settings.get(field) or "").split(","))
    return list(dict.fromkeys(part for part in values if part))


def _integer(settings, field, minimum, maximum):
    value = str(settings.get(field, "")).strip()
    if not value.isdigit() or not minimum <= int(value) <= maximum:
        raise ValueError(f"{field} must be an integer in {minimum}..{maximum}")
    return int(value)


def sync_settings(settings, changed_since=None):
    """Translate UCC values to data for restSearch. Never expand them as SPL."""
    names = _csv(settings, "instances")
    if not names or any(not re.fullmatch(r"[a-zA-Z]\w{0,49}", name) for name in names):
        raise ValueError("Configure MISP42 instance names in Configuration > Enterprise Security")
    weight = _integer(settings, "weight", 1, 100)
    retention = _integer(settings, "retention_days", 1, 3650)
    body = json.loads(settings.get("extra_filters") or "{}")
    if not isinstance(body, dict) or set(body) - EXTRA_FILTERS:
        raise ValueError("Unsupported extra_filters. See the MISP42 Enterprise Security guide.")
    # Fix time bounds across the count probe, all pages and all instances.
    now = int(time.time())
    body.update(returnFormat="json", withAttachments=False, includeEventUuid=True,
                last=now - retention * 86400)
    if changed_since:
        seconds = int(changed_since[:-1]) * {"d": 86400, "h": 3600, "m": 60}[changed_since[-1]]
        # /attributes/restSearch applies timestamp at attribute scope. Keep
        # any additional attribute_timestamp constraint supplied by the user.
        body["timestamp"] = now - seconds
    types = _csv(settings, "types")
    if set(types) - set(ES_TYPES):
        raise ValueError("Unsupported MISP type in Enterprise Security settings")
    if types:
        body["type"] = {"OR": types}
    for field, operator in (("tags", "OR"), ("not_tags", "NOT")):
        tags = _csv(settings, field)
        if tags:
            body.setdefault("tags", {})[operator] = tags
    orgs = _csv(settings, "orgs")
    if orgs:
        body["org"] = {"OR": orgs}
    if settings.get("threat_level_id"):
        body["threat_level_id"] = _integer(settings, "threat_level_id", 1, 4)
    if settings.get("decaying_model"):
        model = _integer(settings, "decaying_model", 1, 2147483647)
        body.update(decayingModel=model, excludeDecayed=True, includeDecayScore=True)
    if settings.get("decay_score_threshold") not in ("", None):
        if "decayingModel" not in body:
            raise ValueError("A decay score threshold requires a decaying model")
        # MISP ignores a top-level zero score as an empty filter.
        body["modelOverrides"] = {"threshold": _integer(settings, "decay_score_threshold", 0, 100)}
    return names, weight, body


@Configuration(distributed=False)
class MispEsSyncCommand(GeneratingCommand):
    """Preview or feed ES indicators. Only the scheduled SPL writes the lookup."""

    changed_since = Option(require=False, validate=validators.Match("changed_since", r"^[1-9]\d*[mhd]$"))

    def log_info(self, msg):
        self.logger.info(msg)

    def log_debug(self, msg):
        self.logger.debug(msg)

    def log_error(self, msg):
        self.logger.error(msg)

    def log_warn(self, msg):
        self.logger.warning(msg)

    def generate(self):
        self.logger.setLevel(logging_level(self.service, APP))
        settings = stanza_content(self.service, APP, "enterprise_security")
        names, weight, filters = sync_settings(settings, self.changed_since)
        merged = {}
        checker = None
        started = int(time.time())
        for name in names:
            config = prepare_config(self, APP, name, self.service.storage_passwords)
            if checker is None:
                # Share the global response and time limits across instances.
                checker = create_limit_checker(config, logger=self.logger)
            base_url = config["misp_url"]
            config.update(misp_url=base_url + "/attributes/restSearch", limit=1000, page=0)
            body = filters.copy()
            configure_es_request(body, config)
            connection, _ = urllib_init_pool(self, config)
            if connection is None:
                raise ValueError(f"ES refresh aborted: unable to connect to {name}")
            self.log_info(f"[ES-101] Fetching ES indicators from {name}")
            try:
                pages = iter_attribute_pages(
                    self, connection, config, body, limit_checker=checker, require_complete=True
                )
                rows = es_snapshot((a for page in pages for a in page), name, base_url, weight)
            finally:
                connection.clear()
            for row in rows:
                row["refreshed_at"] = started
                merge_es_rows(merged, row)
            self.log_info(f"[ES-102] Completed {name}, {len(merged)} unique indicators so far")

        results = list(merged.values())
        if not results and not self.changed_since:
            results.append({"ioc_type": "empty", "ioc_value": "-", "misp_instance": ",".join(names),
                            "refreshed_at": started, "source_count": 0})
        yield from validated_es_records(self, results, config)


if __name__ == "__main__":
    dispatch(MispEsSyncCommand, sys.argv, sys.stdin, sys.stdout, __name__)
