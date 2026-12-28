"""NetFlow contract validation and task handling."""

from datetime import datetime, timedelta, timezone

CONTRACT_VERSION = 1
VERSIONS = (5, 9, 10)
MAX_LEASE_MS = 120000

_CONFIG_KEYS = {
    "contract",
    "revision",
    "enabled",
    "collectorIp",
    "collectorPort",
    "version",
    "leaseUntil",
}
_BODY_KEYS = (
    "enabled",
    "collectorIp",
    "collectorPort",
    "version",
    "leaseUntil",
)


def advertisement(agent_build, vpp_build, versions=VERSIONS):
    """Return the NetFlow capability advertisement."""
    if not isinstance(agent_build, str) or not agent_build:
        raise ValueError("agent_build must be a non-empty string")
    if not isinstance(vpp_build, str) or not vpp_build:
        raise ValueError("vpp_build must be a non-empty string")
    if (
        not isinstance(versions, (tuple, list))
        or not versions
        or any(type(version) is not int or version not in VERSIONS for version in versions)
        or len(set(versions)) != len(versions)
    ):
        raise ValueError("versions must be a non-empty unique subset of VERSIONS")
    return {
        "netflow": {
            "contract": CONTRACT_VERSION,
            "versions": list(versions),
            "agentBuild": agent_build,
            "vppBuild": vpp_build,
        }
    }


def parse_advertisement(session):
    """Validate and normalize a NetFlow advertisement from a session."""
    try:
        value = session["netflow"]
        if not isinstance(value, dict) or set(value) != {
            "contract",
            "versions",
            "agentBuild",
            "vppBuild",
        }:
            return None
        versions = value["versions"]
        if (
            type(value["contract"]) is not int
            or value["contract"] != CONTRACT_VERSION
            or not isinstance(versions, list)
            or not versions
            or any(type(version) is not int or version not in VERSIONS for version in versions)
            or len(set(versions)) != len(versions)
            or not _non_empty_string(value["agentBuild"])
            or not _non_empty_string(value["vppBuild"])
        ):
            return None
        return {
            "contract": CONTRACT_VERSION,
            "versions": list(versions),
            "agentBuild": value["agentBuild"],
            "vppBuild": value["vppBuild"],
        }
    except (KeyError, TypeError):
        return None


def apply_configure(payload, store, exporter, now):
    """Validate and apply a configure task, persisting only successful changes.

    The exporter receives the parsed leaseUntil timestamp as its deadline; this
    honors the accepted lease rather than extending it to a fixed 120 seconds.
    """
    revision = payload.get("revision") if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or set(payload) != _CONFIG_KEYS:
        return _failure(revision, "INVALID_CONFIG")
    if type(payload["contract"]) is not int or payload["contract"] != CONTRACT_VERSION:
        return _failure(revision, "UNSUPPORTED")
    try:
        body, lease_deadline = _validate_config(payload, now)
    except (TypeError, ValueError, OverflowError):
        return _failure(revision, "INVALID_CONFIG")

    try:
        previous = store.load()
    except Exception:
        return _failure(revision, "INVALID_CONFIG")
    if previous is not None:
        if not isinstance(previous, dict):
            return _failure(revision, "INVALID_CONFIG")
        previous_revision = previous.get("revision")
        previous_body = previous.get("body")
        if type(previous_revision) is not int or not isinstance(previous_body, dict):
            return _failure(revision, "INVALID_CONFIG")
        if revision < previous_revision:
            return _failure(revision, "INVALID_CONFIG")
        if revision == previous_revision and not _same_revision_allowed(body, previous_body):
            return _failure(revision, "INVALID_CONFIG")

    try:
        if body["enabled"]:
            exporter.start(
                body["collectorIp"],
                body["collectorPort"],
                body["version"],
                lease_deadline,
            )
        else:
            exporter.stop()
    except Exception:
        return _failure(revision, "APPLY_FAILED")

    try:
        store.save({"revision": revision, "body": body})
    except Exception:
        if body["enabled"]:
            try:
                exporter.stop()
            except Exception:
                pass
        return _failure(revision, "APPLY_FAILED")
    return _success(revision)


def read_actual(store, exporter, now):
    """Report live exporter state without treating persisted state as active."""
    state = store.load()
    revision = state.get("revision", 0) if isinstance(state, dict) else 0
    if type(revision) is not int or revision < 0:
        revision = 0
    body = state.get("body") if isinstance(state, dict) else None
    try:
        active = exporter.active()
        deadline = exporter.lease_deadline()
    except Exception:
        active = False
        deadline = None
    if active and isinstance(deadline, datetime) and deadline > now and isinstance(body, dict):
        actual = {
            "contract": CONTRACT_VERSION,
            "revision": revision,
            "enabled": True,
            "collectorIp": body.get("collectorIp"),
            "collectorPort": body.get("collectorPort"),
            "version": body.get("version"),
            "leaseUntil": _format_utc(deadline),
        }
    else:
        actual = _disabled_actual(revision)
    return {
        "contract": CONTRACT_VERSION,
        "revision": revision,
        "ok": True,
        "errorCode": None,
        "actual": actual,
    }


def _validate_config(payload, now):
    revision = payload["revision"]
    if type(revision) is not int or revision <= 0 or type(payload["enabled"]) is not bool:
        raise ValueError("invalid revision or enabled flag")
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if payload["enabled"]:
        ip = payload["collectorIp"]
        if not _valid_ipv4(ip):
            raise ValueError("invalid collector IP")
        port = payload["collectorPort"]
        version = payload["version"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid collector port")
        if type(version) is not int or version not in VERSIONS:
            raise ValueError("invalid NetFlow version")
        deadline = _parse_utc(payload["leaseUntil"])
        current = _as_utc(now)
        if deadline <= current or deadline > current + timedelta(milliseconds=MAX_LEASE_MS):
            raise ValueError("lease outside permitted window")
    else:
        if any(payload[key] is not None for key in _BODY_KEYS[1:]):
            raise ValueError("disabled configuration must not have a destination")
        deadline = None
    body = {key: payload[key] for key in _BODY_KEYS}
    return body, deadline


def _same_revision_allowed(body, previous_body):
    if body["enabled"] is False and previous_body.get("enabled") is False:
        return all(body[key] is None for key in _BODY_KEYS[1:]) and all(
            previous_body.get(key) is None for key in _BODY_KEYS[1:]
        )
    if not body["enabled"] or previous_body.get("enabled") is not True:
        return False
    same_config = all(
        body[key] == previous_body.get(key)
        for key in ("enabled", "collectorIp", "collectorPort", "version")
    )
    if not same_config:
        return False
    try:
        return _parse_utc(body["leaseUntil"]) >= _parse_utc(previous_body["leaseUntil"])
    except (TypeError, ValueError, OverflowError):
        return False


def _valid_ipv4(value):
    if not isinstance(value, str):
        return False
    pieces = value.split(".")
    if len(pieces) != 4:
        return False
    octets = []
    for piece in pieces:
        if not piece or not piece.isascii() or not piece.isdigit():
            return False
        if len(piece) > 1 and piece[0] == "0":
            return False
        number = int(piece)
        if number > 255:
            return False
        octets.append(number)
    return octets[0] not in (0, 127) and octets[0] < 224


def _parse_utc(value):
    if not isinstance(value, str) or not value:
        raise ValueError("leaseUntil must be a string")
    if value.endswith("Z"):
        normalized = value[:-1] + "+00:00"
    elif value.endswith("+00:00"):
        normalized = value
    else:
        raise ValueError("leaseUntil must use UTC")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("leaseUntil must use UTC")
    return parsed.astimezone(timezone.utc)


def _format_utc(value):
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _as_utc(value):
    if value.utcoffset() != timedelta(0):
        raise ValueError("now must be UTC")
    return value.astimezone(timezone.utc)


def _non_empty_string(value):
    return isinstance(value, str) and bool(value)


def _success(revision):
    return {
        "contract": CONTRACT_VERSION,
        "revision": revision,
        "ok": True,
        "errorCode": None,
        "actual": None,
    }


def _failure(revision, error_code):
    return {
        "contract": CONTRACT_VERSION,
        "revision": revision,
        "ok": False,
        "errorCode": error_code,
        "actual": None,
    }


def _disabled_actual(revision):
    return {
        "contract": CONTRACT_VERSION,
        "revision": revision,
        "enabled": False,
        "collectorIp": None,
        "collectorPort": None,
        "version": None,
        "leaseUntil": None,
    }
