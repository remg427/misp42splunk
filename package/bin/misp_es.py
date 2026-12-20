"""MISP attribute projection for the MISP42 Enterprise Security lookup."""

import ipaddress
import re
import time
from urllib.parse import urlsplit
from uuid import UUID


_HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
_TEXT_TYPES = {"user-agent": "http_user_agent", "email-subject": "subject", "filename": "file_name"}
ES_TYPES = (
    "ip-src", "ip-dst", "domain", "hostname", "domain|ip", "url", "email-src",
    *_TEXT_TYPES, *_HASH_LENGTH, *("filename|" + name for name in _HASH_LENGTH),
)


def configure_es_request(body, config):
    """Always fetch a complete set of published, actionable attributes."""
    if config["page"] != 0 or config["limit"] <= 0:
        raise ValueError("output=es requires page=0 and a positive page size")
    body.update(published=True, to_ids=True, deleted=False, enforceWarninglist=True,
                order="Attribute.event_id,Attribute.id", includeEventTags=True, includeContext=True)
    body.setdefault("type", {"OR": list(ES_TYPES)})
    config["include_sightings"] = False


def _domain(value):
    value = value.lower().rstrip(".")
    if len(value) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in value.split(".")
    ):
        return value


def _ip(value):
    if "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None


def indicators(kind, value):
    """Emit only exact matches supported by the CIM searches."""
    value = value.strip()
    if not value or re.search(r"[\x00-\x1f\x7f]", value):
        return
    if kind == "domain|ip":
        domain, _, address = value.partition("|")
        domain, address = _domain(domain), _ip(address)
        if domain and address:
            yield "domain", domain
            yield "ip", address
    elif kind in ("ip-src", "ip-dst"):
        address = _ip(value)
        if address:
            yield "ip", address
    elif kind in ("domain", "hostname"):
        domain = _domain(value)
        if domain:
            yield "domain", domain
    elif kind == "url":
        try:
            url = urlsplit(value)
            if (url.scheme in ("http", "https") and url.hostname and
                    url.username is None and not re.search(r"\s", value)):
                yield "url", value
        except ValueError:
            return
    elif kind == "email-src":
        if re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", value):
            yield "email", value.lower()
    elif kind in _TEXT_TYPES:
        yield _TEXT_TYPES[kind], value
    else:
        name = None
        if kind.startswith("filename|"):
            kind = kind.split("|", 1)[1]
            name, _, value = value.rpartition("|")
            if not name.strip():
                return
        if len(value) == _HASH_LENGTH.get(kind) and re.fullmatch("[a-fA-F0-9]+", value):
            if name:
                yield "file_name", name.strip()
            yield "file_hash", value.lower()


def _event_root(base_url):
    """Only build links from the configured HTTPS server, never from event data."""
    if (not isinstance(base_url, str) or len(base_url) > 1024
            or re.search(r"[\s\x00-\x1f\x7f\\?#]", base_url)):
        return ""
    try:
        url = urlsplit(base_url)
        host, port = url.hostname, url.port
        if (url.scheme != "https" or not host or url.username is not None
                or not (_domain(host) or _ip(host))):
            return ""
    except ValueError:
        return ""
    authority = f"[{host}]" if ":" in host else host
    if port:
        authority += f":{port}"
    if url.netloc.lower() != authority:
        return ""
    for segment in url.path.strip("/").split("/"):
        if segment in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._~-]*", segment):
            return ""
    return "https://" + authority + url.path.rstrip("/") + "/events/view/"


def _text(value, limit):
    """Keep context single-line and bounded. Never serialize a nested MISP object."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(value)[:limit]).strip()


def _context(attr, event):
    org = event.get("Orgc") or event.get("Org") or {}
    level = event.get("ThreatLevel") or {}
    tags = {}
    confidence = ""
    for source in (attr, event):
        for field in ("confidence", "confidence_score"):
            confidence = confidence or _text(source.get(field), 64)
        source_tags = source.get("Tag") or []
        if isinstance(source_tags, dict):
            source_tags = [source_tags]
        for tag in source_tags:
            if not isinstance(tag, dict):
                continue
            name = _text(tag.get("name"), 256)
            if name:
                tags[name] = None
            if name.startswith("misp:confidence-level=") and not confidence:
                confidence = _text(tag.get("numerical_value"), 64) or name.split("=", 1)[1].strip('"')[:64]
    return {
        "misp_event_uuid": _text(attr.get("event_uuid") or event.get("uuid"), 36),
        "misp_event_info": _text(event.get("info"), 512),
        "misp_org": _text(org.get("name") or event.get("orgc_id") or event.get("org_id"), 128),
        "misp_tags": "; ".join(tags)[:2048],
        "misp_threat_level": _text(level.get("name") or event.get("threat_level_id"), 64),
        "misp_confidence": confidence,
        "misp_first_seen": _text(attr.get("first_seen"), 64),
        "misp_last_seen": _text(attr.get("last_seen"), 64),
    }


def _expired(source):
    for field in ("revoked", "decayed"):
        if str(source.get(field)).lower() in ("1", "true"):
            return True
    # MISP excludeDecayed excludes the attribute only if every model agrees.
    scores = source.get("decay_score")
    if isinstance(scores, dict):
        scores = [scores]
    return isinstance(scores, list) and bool(scores) and all(
        isinstance(score, dict) and str(score.get("decayed")).lower() in ("1", "true")
        for score in scores
    )


def merge_es_rows(rows, row):
    """Combine normalized snapshots, keeping the newest source and its context."""
    if row["ioc_type"] == "empty":
        return
    key = row["ioc_type"], row["ioc_value"]
    previous = rows.get(key)
    if previous is None:
        rows[key] = row.copy()
        return
    winner = max((previous, row), key=lambda r: (
        int(r["misp_timestamp"]), r["misp_instance"], r["misp_attribute_uuid"]
    ))
    count = int(previous["source_count"]) + int(row["source_count"])
    rows[key] = dict(winner, source_count=count)


def es_snapshot(attributes, instance, base_url=None, weight=60):
    """Deduplicate by indicator, retaining the newest attribute for ES triage."""
    if not re.fullmatch(r"[0-9]{1,3}", str(weight)) or not 1 <= int(weight) <= 100:
        raise ValueError("ES weight must be an integer from 1 to 100")
    root = _event_root(base_url)
    rows = {}
    seen = set()
    refreshed = int(time.time())
    for attr in attributes:
        if not isinstance(attr.get("value"), str) or "to_ids" not in attr:
            raise ValueError("Incomplete MISP response: missing attribute fields")
        uuid = str(UUID(attr["uuid"]))
        if uuid in seen:
            raise ValueError("Incomplete MISP response: repeated attribute across pages")
        seen.add(uuid)
        if str(attr.get("to_ids")).lower() not in ("1", "true"):
            continue
        if str(attr.get("deleted", False)).lower() not in ("0", "false"):
            continue
        event = attr.get("Event") or {}
        if (str(event.get("published", True)).lower() not in ("1", "true")
                or _expired(attr) or _expired(event)):
            continue
        kind = attr["type"]
        keys = list(indicators(kind, attr["value"]))
        if not keys:
            continue
        event_id = str(attr.get("event_id") or event.get("id", ""))
        if not re.fullmatch("[0-9]{1,20}", event_id):
            raise ValueError("Missing or invalid event ID in MISP response")
        context = _context(attr, event)
        for ioc_type, ioc_value in keys:
            merge_es_rows(rows, {
                **context,
                "ioc_type": ioc_type,
                "ioc_value": ioc_value,
                "misp_instance": instance,
                "misp_type": kind,
                "misp_event_id": event_id,
                "misp_event_url": root + event_id if root else "",
                "misp_attribute_uuid": uuid,
                "misp_timestamp": int(attr["timestamp"]),
                "refreshed_at": refreshed,
                "source_count": 1,
                "weight": int(weight),
            })

    if not rows:
        # A successful empty refresh must retire old matches. An errored
        # search emits no rows and outputlookup preserves the previous data.
        return [{"ioc_type": "empty", "ioc_value": "-", "misp_instance": instance,
                 "refreshed_at": refreshed, "source_count": 0}]
    return list(rows.values())
