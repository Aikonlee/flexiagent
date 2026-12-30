"""Application diversion contract validation and task handling."""

import ipaddress
import unicodedata

from .backend import Backend


CONTRACT_VERSION = 1
_MAX_SAFE_INTEGER = 9007199254740991
_POLICY_KEYS = {"id", "revision", "subject", "match", "egress"}
_MATCH_KEYS = {"protocol", "ports", "source", "destination", "interfaceMark"}


def advertisement(agent_build, linux_build, vpp_build):
    """Return the application diversion capability advertisement."""
    for name, value in (
        ("agent_build", agent_build),
        ("linux_build", linux_build),
        ("vpp_build", vpp_build),
    ):
        if not isinstance(value, str) or not value or value.strip() != value:
            raise ValueError(f"{name} must be a non-empty trimmed string")
    return {
        "appDiversion": {
            "contract": CONTRACT_VERSION,
            "agentBuild": agent_build,
            "linuxBuild": linux_build,
            "vppBuild": vpp_build,
            "identityKinds": ["app"],
        }
    }


def apply_replace(params, store, backend: Backend):
    """Validate, apply and persist a complete policy replacement."""
    generation = params.get("generation") if isinstance(params, dict) else None
    response_generation = generation if type(generation) is int else 0
    if not isinstance(params, dict):
        return _failure(response_generation, "INVALID_CONFIG")
    if type(params.get("contract")) is not int or params["contract"] != CONTRACT_VERSION:
        return _failure(response_generation, "UNSUPPORTED")
    if set(params) != {"contract", "generation", "policies"}:
        return _failure(response_generation, "INVALID_CONFIG")
    try:
        policies = _validate_policies(params["policies"])
        generation = params["generation"]
        if type(generation) is not int or not 1 <= generation <= _MAX_SAFE_INTEGER:
            raise ValueError("invalid generation")
    except (TypeError, ValueError, OverflowError):
        return _failure(response_generation, "INVALID_CONFIG")

    try:
        previous = store.load()
    except Exception:
        return _failure(generation, "INVALID_CONFIG")
    if previous is not None:
        if not isinstance(previous, dict):
            return _failure(generation, "INVALID_CONFIG")
        previous_generation = previous.get("generation")
        previous_policies = previous.get("policies")
        if type(previous_generation) is not int or previous_generation <= 0 or not isinstance(previous_policies, list):
            return _failure(generation, "INVALID_CONFIG")
        if generation < previous_generation:
            return _failure(generation, "INVALID_CONFIG")
        if generation == previous_generation:
            if policies != previous_policies:
                return _failure(generation, "INVALID_CONFIG")
            try:
                actual = backend.read_back()
            except Exception:
                return _failure(generation, "MISMATCH")
            if actual == policies:
                return _success(generation)

    try:
        backend.apply(policies)
    except Exception:
        return _failure(generation, "APPLY_FAILED")
    try:
        actual = backend.read_back()
    except Exception:
        return _failure(generation, "MISMATCH")
    if actual != policies:
        return _failure(generation, "MISMATCH")
    try:
        store.save({"generation": generation, "policies": policies})
    except Exception:
        return _failure(generation, "APPLY_FAILED")
    return _success(generation)


def read_actual(params, store, backend):
    """Return persisted generation and effective backend policy state."""
    generation = params.get("generation") if isinstance(params, dict) else None
    response_generation = generation if type(generation) is int else 0
    if (
        not isinstance(params, dict)
        or set(params) != {"contract", "generation"}
        or type(params["contract"]) is not int
        or params["contract"] != CONTRACT_VERSION
        or type(generation) is not int
        or generation <= 0
    ):
        return _failure(response_generation, "UNSUPPORTED")
    try:
        state = store.load()
    except Exception:
        return _failure(response_generation, "APPLY_FAILED")
    stored_generation = 0
    if state is not None:
        if isinstance(state, dict):
            candidate_generation = state.get("generation", 0)
            if type(candidate_generation) is int and candidate_generation >= 0:
                stored_generation = candidate_generation
    try:
        policies = backend.read_back()
    except Exception:
        return _failure(response_generation, "MISMATCH")
    return {
        "contract": CONTRACT_VERSION,
        "generation": generation,
        "ok": True,
        "errorCode": None,
        "actual": {
            "contract": CONTRACT_VERSION,
            "generation": stored_generation,
            "policies": policies,
        },
    }


def _validate_policies(policies):
    if not isinstance(policies, list):
        raise ValueError("policies must be a list")
    normalized = []
    seen_ids = set()
    for policy in policies:
        if not isinstance(policy, dict) or set(policy) != _POLICY_KEYS:
            raise ValueError("invalid policy fields")
        policy_id = policy["id"]
        if not _non_empty_string(policy_id) or policy_id in seen_ids:
            raise ValueError("invalid or duplicate policy id")
        seen_ids.add(policy_id)
        revision = policy["revision"]
        if type(revision) is not int or not 1 <= revision <= _MAX_SAFE_INTEGER:
            raise ValueError("invalid policy revision")
        subject = policy["subject"]
        if not isinstance(subject, dict) or set(subject) != {"kind", "identifier"}:
            raise ValueError("invalid subject")
        identifier = subject["identifier"]
        if (
            subject["kind"] != "app"
            or not _non_empty_string(identifier)
            or identifier.strip() != identifier
            or any(unicodedata.category(char) == "Cc" for char in identifier)
        ):
            raise ValueError("invalid subject identity")
        match = _validate_match(policy["match"])
        egress = _validate_egress(policy["egress"])
        normalized.append({
            "id": policy_id,
            "revision": revision,
            "subject": {"kind": "app", "identifier": identifier},
            "match": match,
            "egress": egress,
        })
    return sorted(normalized, key=lambda item: item["id"])


def _validate_match(match):
    if (
        not isinstance(match, dict)
        or not {"protocol", "ports"}.issubset(match)
        or not set(match).issubset(_MATCH_KEYS)
    ):
        raise ValueError("invalid match fields")
    protocol = match["protocol"]
    if protocol not in ("tcp", "udp"):
        raise ValueError("invalid protocol")
    ports = match["ports"]
    if not isinstance(ports, dict) or set(ports) != {"from", "to"}:
        raise ValueError("invalid ports")
    port_from, port_to = ports["from"], ports["to"]
    if (
        type(port_from) is not int
        or type(port_to) is not int
        or not 1 <= port_from <= port_to <= 65535
    ):
        raise ValueError("invalid port range")
    result = {"protocol": protocol, "ports": {"from": port_from, "to": port_to}}
    for axis in ("source", "destination"):
        if axis in match:
            value = match[axis]
            if not isinstance(value, str) or not value:
                raise ValueError("invalid network")
            network = ipaddress.IPv4Network(value, strict=True)
            if str(network) != value:
                raise ValueError("non-canonical network")
            result[axis] = value
    if not any(axis in result for axis in ("source", "destination")):
        raise ValueError("match requires a source or destination")
    if "interfaceMark" in match:
        mark = match["interfaceMark"]
        if type(mark) is not int or not 1 <= mark <= 4294967295:
            raise ValueError("invalid interface mark")
        result["interfaceMark"] = mark
    return result


def _validate_egress(egress):
    if not isinstance(egress, dict):
        raise ValueError("invalid egress")
    kind = egress.get("kind")
    if kind == "underlay":
        if set(egress) != {"kind"}:
            raise ValueError("invalid underlay egress")
        return {"kind": "underlay"}
    if kind == "interface":
        if set(egress) != {"kind", "devId"} or not _non_empty_string(egress.get("devId")):
            raise ValueError("invalid interface egress")
        return {"kind": "interface", "devId": egress["devId"]}
    if kind == "tunnel":
        if (
            set(egress) != {"kind", "num", "side", "devId"}
            or type(egress.get("num")) is not int
            or egress["num"] <= 0
            or egress.get("side") not in ("A", "B")
            or not _non_empty_string(egress.get("devId"))
        ):
            raise ValueError("invalid tunnel egress")
        return {
            "kind": "tunnel",
            "num": egress["num"],
            "side": egress["side"],
            "devId": egress["devId"],
        }
    raise ValueError("unknown egress kind")


def _non_empty_string(value):
    return isinstance(value, str) and bool(value)


def _success(generation):
    return {
        "contract": CONTRACT_VERSION,
        "generation": generation,
        "ok": True,
        "errorCode": None,
        "actual": None,
    }


def _failure(generation, error_code):
    return {
        "contract": CONTRACT_VERSION,
        "generation": generation,
        "ok": False,
        "errorCode": error_code,
        "actual": None,
    }
