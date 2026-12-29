"""VRF segmentation contract validation and task handling."""

import ipaddress
import re

from .backend import Backend


CONTRACT_VERSION = 1
_MAX_SAFE_INTEGER = 9007199254740991
_VRF_KEYS = {"name", "vrfId", "revision", "members", "routes", "exports", "tunnels", "policies"}
_VLAN_TAG = re.compile(r"^(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])$")
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def advertisement(agent_build, linux_build, vpp_build):
    """Return the VRF segmentation capability advertisement."""
    for name, value in (
        ("agent_build", agent_build),
        ("linux_build", linux_build),
        ("vpp_build", vpp_build),
    ):
        if not isinstance(value, str) or not value or value.strip() != value:
            raise ValueError(f"{name} must be a non-empty trimmed string")
    return {
        "vrf": {
            "contract": CONTRACT_VERSION,
            "agentBuild": agent_build,
            "linuxBuild": linux_build,
            "vppBuild": vpp_build,
        }
    }


def apply_replace(params, store, backend: Backend):
    """Validate, apply and persist a complete device-local VRF replacement."""
    generation = params.get("generation") if isinstance(params, dict) else None
    response_generation = generation if type(generation) is int else 0
    if not isinstance(params, dict):
        return _failure(response_generation, "INVALID_CONFIG")
    if type(params.get("contract")) is not int or params["contract"] != CONTRACT_VERSION:
        return _failure(response_generation, "UNSUPPORTED")
    if set(params) != {"contract", "generation", "vrfs"}:
        return _failure(response_generation, "INVALID_CONFIG")
    try:
        generation = params["generation"]
        if type(generation) is not int or not 1 <= generation <= _MAX_SAFE_INTEGER:
            raise ValueError("invalid generation")
        vrfs = _validate_vrfs(params["vrfs"])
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
        previous_vrfs = previous.get("vrfs")
        if (
            type(previous_generation) is not int
            or not 1 <= previous_generation <= _MAX_SAFE_INTEGER
            or not isinstance(previous_vrfs, list)
        ):
            return _failure(generation, "INVALID_CONFIG")
        if generation < previous_generation:
            return _failure(generation, "INVALID_CONFIG")
        if generation == previous_generation:
            if vrfs != previous_vrfs:
                return _failure(generation, "INVALID_CONFIG")
            try:
                actual = backend.read_back()
            except Exception:
                return _failure(generation, "MISMATCH")
            if _effective_state_matches(actual, vrfs):
                return _success(generation)
            # Persisted state can survive a reboot that clears VPP state.

    try:
        backend.apply(vrfs)
    except Exception:
        return _failure(generation, "APPLY_FAILED")
    try:
        actual = backend.read_back()
    except Exception:
        return _failure(generation, "MISMATCH")
    if not _effective_state_matches(actual, vrfs):
        return _failure(generation, "MISMATCH")
    try:
        store.save({"generation": generation, "vrfs": vrfs})
    except Exception:
        return _failure(generation, "APPLY_FAILED")
    return _success(generation)


def read_actual(params, store, backend):
    """Return persisted generation and effective backend VRF state."""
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
    if isinstance(state, dict):
        candidate = state.get("generation", 0)
        if type(candidate) is int and 1 <= candidate <= _MAX_SAFE_INTEGER:
            stored_generation = candidate
    try:
        vrfs = backend.read_back()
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
            "vrfs": vrfs,
        },
    }


def _validate_vrfs(vrfs):
    if not isinstance(vrfs, list):
        raise ValueError("vrfs must be a list")
    result = []
    names = set()
    vrf_ids = set()
    all_dev_ids = set()
    for item in vrfs:
        if not isinstance(item, dict) or set(item) != _VRF_KEYS:
            raise ValueError("invalid VRF fields")
        name = item["name"]
        vrf_id = item["vrfId"]
        revision = item["revision"]
        if not isinstance(name, str) or not _NAME.fullmatch(name) or name in names:
            raise ValueError("invalid or duplicate VRF name")
        if type(vrf_id) is not int or not 1000 <= vrf_id <= 65535 or vrf_id in vrf_ids:
            raise ValueError("invalid or duplicate VRF id")
        if type(revision) is not int or not 1 <= revision <= _MAX_SAFE_INTEGER:
            raise ValueError("invalid VRF revision")
        names.add(name)
        vrf_ids.add(vrf_id)
        members, dev_ids = _validate_members(item["members"], all_dev_ids)
        all_dev_ids.update(dev_ids)
        routes = _validate_routes(item["routes"], dev_ids)
        exports = _validate_exports(item["exports"], vrf_id)
        if not isinstance(item["tunnels"], list) or item["tunnels"]:
            raise ValueError("tunnels must be empty")
        if not isinstance(item["policies"], list) or item["policies"]:
            raise ValueError("policies must be empty")
        result.append({
            "name": name,
            "vrfId": vrf_id,
            "revision": revision,
            "members": members,
            "routes": routes,
            "exports": exports,
            "tunnels": item["tunnels"],
            "policies": item["policies"],
        })

    for vrf in result:
        for export in vrf["exports"]:
            if export["to"] not in vrf_ids or export["to"] == vrf["vrfId"]:
                raise ValueError("export target must be another VRF in this payload")
    return sorted(result, key=lambda vrf: vrf["vrfId"])


def _validate_members(members, globally_seen):
    if not isinstance(members, list):
        raise ValueError("members must be a list")
    result = []
    seen = set()
    for member in members:
        if not isinstance(member, dict):
            raise ValueError("invalid member")
        fields = set(member)
        if fields not in ({"devId"}, {"devId", "parentDevId", "vlanTag"}):
            raise ValueError("invalid member fields")
        dev_id = member["devId"]
        if not _non_empty_string(dev_id) or dev_id in seen or dev_id in globally_seen:
            raise ValueError("invalid or duplicate member devId")
        normalized = {"devId": dev_id}
        if fields == {"devId", "parentDevId", "vlanTag"}:
            parent = member["parentDevId"]
            vlan = member["vlanTag"]
            if not _non_empty_string(parent) or not isinstance(vlan, str) or not _VLAN_TAG.fullmatch(vlan):
                raise ValueError("invalid VLAN member")
            normalized.update({"parentDevId": parent, "vlanTag": vlan})
        seen.add(dev_id)
        result.append(normalized)
    return sorted(result, key=lambda member: member["devId"]), seen


def _validate_routes(routes, member_ids):
    if not isinstance(routes, list):
        raise ValueError("routes must be a list")
    result = []
    destinations = set()
    for route in routes:
        if not isinstance(route, dict) or set(route) != {"destination", "gateway", "devId", "metric"}:
            raise ValueError("invalid route fields")
        destination = _canonical_network(route["destination"])
        gateway = route["gateway"]
        if not isinstance(gateway, str):
            raise ValueError("invalid gateway")
        address = ipaddress.IPv4Address(gateway)
        if str(address) != gateway:
            raise ValueError("invalid gateway")
        dev_id = route["devId"]
        metric = route["metric"]
        if not _non_empty_string(dev_id) or dev_id not in member_ids:
            raise ValueError("route devId must be a member")
        if type(metric) is not int or not 0 <= metric <= 65535:
            raise ValueError("invalid route metric")
        if destination in destinations:
            raise ValueError("duplicate route destination")
        destinations.add(destination)
        result.append({
            "destination": destination,
            "gateway": gateway,
            "devId": dev_id,
            "metric": metric,
        })
    return sorted(result, key=lambda route: route["destination"])


def _validate_exports(exports, source_id):
    if not isinstance(exports, list):
        raise ValueError("exports must be a list")
    result = []
    for export in exports:
        if not isinstance(export, dict) or set(export) != {"to", "prefix"}:
            raise ValueError("invalid export fields")
        target = export["to"]
        if type(target) is not int or target == source_id:
            raise ValueError("invalid export target")
        result.append({"to": target, "prefix": _canonical_network(export["prefix"])})
    return sorted(result, key=lambda export: (export["to"], export["prefix"]))


def _canonical_network(value):
    if not isinstance(value, str):
        raise ValueError("invalid IPv4 CIDR")
    network = ipaddress.IPv4Network(value, strict=True)
    if str(network) != value:
        raise ValueError("non-canonical IPv4 CIDR")
    return value


def _effective_state_matches(actual, normalized):
    if not isinstance(actual, list) or len(actual) != len(normalized):
        return False
    expected_by_id = {vrf["vrfId"]: vrf for vrf in normalized}
    seen = set()
    for effective in actual:
        if not isinstance(effective, dict):
            return False
        vrf_id = effective.get("vrfId")
        if type(vrf_id) is not int or vrf_id not in expected_by_id or vrf_id in seen:
            return False
        expected = expected_by_id[vrf_id]
        try:
            comparable = {key: effective[key] for key in expected}
            comparable["members"] = sorted(comparable["members"], key=lambda item: item["devId"])
            comparable["routes"] = sorted(
                comparable["routes"], key=lambda item: item["destination"]
            )
            comparable["exports"] = sorted(
                comparable["exports"], key=lambda item: (item["to"], item["prefix"])
            )
        except (KeyError, TypeError):
            return False
        if any(not _strict_equal(comparable[key], value) for key, value in expected.items()):
            return False
        if "linuxTableId" not in effective or effective["linuxTableId"] is not None:
            return False
        if effective.get("vppTableId") != vrf_id or type(effective.get("vppTableId")) is not int:
            return False
        seen.add(vrf_id)
    return len(seen) == len(expected_by_id)


def _strict_equal(actual, expected):
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _strict_equal(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _strict_equal(actual_value, expected_value)
            for actual_value, expected_value in zip(actual, expected)
        )
    return actual == expected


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
