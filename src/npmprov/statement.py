"""npm provenance admission: subject naming, builder, materials and registry integrity."""

from __future__ import annotations

import base64
import binascii
import hashlib

ERROR = "invalid npm provenance"
STAGES = ("attestation", "subject", "builder", "materials", "integrity", "policy", "verdict")
POLICIES = ("strict", "relaxed")
PREDICATE_TYPE = "https://slsa.dev/provenance/v0.2"
BUILD_TYPES = ("https://github.com/npm/cli/gha/v2", "https://github.com/npm/cli/gha/v1")
COMPLETENESS = ("parameters", "environment", "materials")
DEFAULT_POLICY = "strict"
MAX_SUBJECTS = 2
MAX_MATERIALS = 12
MAX_NAME = 128
MAX_URI = 128
MAX_ID = 64
MAX_CLOCK = 10**10
INTEGRITY_LEN = len("sha512-") + 88
PACKAGE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-")
HEX = frozenset("0123456789abcdef")
ATTESTATION_FIELDS = ("predicateType", "subject", "predicate")
PREDICATE_FIELDS = ("buildType", "builder", "invocation", "materials", "metadata")
METADATA_FIELDS = ("buildInvocationId", "buildStartedOn", "buildFinishedOn", "completeness")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the accepted predicate type and provenance budgets."""
    return {
        "policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "predicate_type": PREDICATE_TYPE,
        "build_types": list(BUILD_TYPES),
        "completeness_keys": list(COMPLETENESS),
        "max_materials": MAX_MATERIALS,
        "stages": list(STAGES),
    }


def package_ref(package, version):
    """Build the npm subject name for one package and version."""
    name = _text(package, MAX_NAME)
    tag = _text(version, MAX_ID)
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        if not scope[1:] or not rest:
            raise ValueError(ERROR)
        parts = (scope[1:], rest)
    else:
        if "/" in name:
            raise ValueError(ERROR)
        parts = (name,)
    for part in parts:
        if any(char not in PACKAGE_CHARS for char in part):
            raise ValueError(ERROR)
    return f"pkg:npm/{name}@{tag}"


def parse_attestation(document):
    """Validate the attestation envelope and the predicate skeleton."""
    if not isinstance(document, dict) or set(document) != set(ATTESTATION_FIELDS):
        raise ValueError(ERROR)
    kind = _text(document["predicateType"], MAX_URI)
    if kind != PREDICATE_TYPE:
        raise ValueError(ERROR)
    subjects = document["subject"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= MAX_SUBJECTS:
        raise ValueError(ERROR)
    predicate = document["predicate"]
    if not isinstance(predicate, dict) or set(predicate) != set(PREDICATE_FIELDS):
        raise ValueError(ERROR)
    metadata = predicate["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != set(METADATA_FIELDS):
        raise ValueError(ERROR)
    started = _count(metadata["buildStartedOn"], 0, MAX_CLOCK)
    finished = _count(metadata["buildFinishedOn"], 0, MAX_CLOCK)
    completeness = metadata["completeness"]
    if not isinstance(completeness, dict) or set(completeness) != set(COMPLETENESS):
        raise ValueError(ERROR)
    flags = {}
    for key in COMPLETENESS:
        if completeness[key] is not True and completeness[key] is not False:
            raise ValueError(ERROR)
        flags[key] = completeness[key]
    return {
        "state": "attestation",
        "stage": "attestation",
        "stages": list(STAGES[:1]),
        "rawSubjects": list(subjects),
        "buildType": predicate["buildType"],
        "builder": predicate["builder"],
        "invocation": predicate["invocation"],
        "materials": predicate["materials"],
        "startedOn": started,
        "finishedOn": finished,
        "completeness": flags,
        "buildInvocationId": _text(metadata["buildInvocationId"], MAX_ID),
    }


def _digest_map(raw, algorithm="sha512", width=128):
    if not isinstance(raw, dict) or set(raw) != {algorithm}:
        raise ValueError(ERROR)
    return _hexid(raw[algorithm], width)


def check_subject(state, expected):
    """Match the subject name and sha512 against the expected publication."""
    if state.get("state") != "attestation":
        return state
    if not isinstance(expected, dict) or set(expected) != {"package", "version", "sha512"}:
        raise ValueError(ERROR)
    wanted = package_ref(expected["package"], expected["version"])
    pin = _hexid(expected["sha512"], 128)
    subjects = []
    for entry in state["rawSubjects"]:
        if not isinstance(entry, dict) or set(entry) != {"name", "digest"}:
            raise ValueError(ERROR)
        name = _text(entry["name"], MAX_NAME)
        digest = _digest_map(entry["digest"])
        subjects.append({"name": name, "sha512": digest})
    if len(subjects) != 1 or subjects[0]["name"] != wanted:
        raise ValueError(ERROR)
    if subjects[0]["sha512"] != pin:
        raise ValueError(ERROR)
    return {
        "state": "subject",
        "stage": "subject",
        "stages": list(STAGES[:2]),
        "name": wanted,
        "sha512": pin,
        "buildType": state["buildType"],
        "builder": state["builder"],
        "invocation": state["invocation"],
        "materials": state["materials"],
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
        "completeness": dict(state["completeness"]),
        "buildInvocationId": state["buildInvocationId"],
    }


def check_builder(state, trusted):
    """Match builder identity and build type against the guardrails."""
    if state.get("state") != "subject":
        return state
    if isinstance(trusted, str) or not isinstance(trusted, (list, tuple)) or not trusted:
        raise ValueError(ERROR)
    allowed = [_text(item, MAX_URI) for item in trusted]
    builder = state["builder"]
    if not isinstance(builder, dict) or set(builder) != {"id"}:
        raise ValueError(ERROR)
    builder_id = _text(builder["id"], MAX_URI)
    if builder_id not in allowed:
        raise ValueError(ERROR)
    build_type = _text(state["buildType"], MAX_URI)
    if build_type not in BUILD_TYPES:
        raise ValueError(ERROR)
    return {
        "state": "builder",
        "stage": "builder",
        "stages": list(STAGES[:3]),
        "name": state["name"],
        "sha512": state["sha512"],
        "builderId": builder_id,
        "buildType": build_type,
        "invocation": state["invocation"],
        "materials": state["materials"],
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
        "completeness": dict(state["completeness"]),
        "buildInvocationId": state["buildInvocationId"],
    }


def _materials(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_MATERIALS:
        raise ValueError(ERROR)
    out = {}
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"uri", "digest"}:
            raise ValueError(ERROR)
        uri = _text(entry["uri"], MAX_URI)
        if uri in out:
            raise ValueError(ERROR)
        out[uri] = _hexid(_digest_map(entry["digest"], "sha1", 40), 40)
    return out


def check_materials(state, pinned):
    """Require materials to match the pinned set and the config source."""
    if state.get("state") != "builder":
        return state
    if not isinstance(pinned, dict) or not pinned:
        raise ValueError(ERROR)
    wanted = {}
    for uri, digest in pinned.items():
        wanted[_text(uri, MAX_URI)] = _hexid(digest, 40)
    observed = _materials(state["materials"])
    if set(observed) != set(wanted):
        raise ValueError(ERROR)
    for uri, digest in observed.items():
        if digest != wanted[uri]:
            raise ValueError(ERROR)
    invocation = state["invocation"]
    if not isinstance(invocation, dict) or set(invocation) != {"configSource", "parameters"}:
        raise ValueError(ERROR)
    source = invocation["configSource"]
    if not isinstance(source, dict) or set(source) != {"uri", "digest"}:
        raise ValueError(ERROR)
    source_uri = _text(source["uri"], MAX_URI)
    source_digest = _hexid(_digest_map(source["digest"], "sha1", 40), 40)
    if source_uri not in observed or observed[source_uri] != source_digest:
        raise ValueError(ERROR)
    return {
        "state": "materials",
        "stage": "materials",
        "stages": list(STAGES[:4]),
        "name": state["name"],
        "sha512": state["sha512"],
        "builderId": state["builderId"],
        "materials": {uri: observed[uri] for uri in sorted(observed)},
        "source": source_uri,
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
        "completeness": dict(state["completeness"]),
    }


def _ref_package(ref):
    """Recover the npm package name from a canonical pkg:npm reference."""
    body = ref[len("pkg:npm/"):]
    start = 1 if body.startswith("@") else 0
    cut = body.find("@", start)
    return body if cut < 0 else body[:cut]


def check_integrity(state, dist):
    """Bind the registry integrity block to the attested subject digest."""
    if state.get("state") != "materials":
        return state
    if not isinstance(dist, dict) or set(dist) != {"integrity", "shasum", "tarball"}:
        raise ValueError(ERROR)
    integrity = _text(dist["integrity"], MAX_NAME)
    if not integrity.startswith("sha512-"):
        raise ValueError(ERROR)
    if len(integrity) != INTEGRITY_LEN:
        raise ValueError(ERROR)
    encoded = integrity[len("sha512-"):]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(ERROR)
    if len(raw) != 64:
        raise ValueError(ERROR)
    digest = raw.hex()
    if digest != state["sha512"]:
        raise ValueError(ERROR)
    shasum = _hexid(dist["shasum"], 40)
    tarball = _text(dist["tarball"], MAX_URI)
    if "://" not in tarball or _ref_package(state["name"]) not in tarball:
        raise ValueError(ERROR)
    return {
        "state": "integrity",
        "stage": "integrity",
        "stages": list(STAGES[:5]),
        "name": state["name"],
        "sha512": digest,
        "shasum": shasum,
        "builderId": state["builderId"],
        "materials": dict(state["materials"]),
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
        "completeness": dict(state["completeness"]),
    }


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge build timeline, completeness flags and freshness."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "integrity":
        return state
    now = _count(now, 0, MAX_CLOCK)
    if state["startedOn"] > state["finishedOn"]:
        raise ValueError(ERROR)
    if state["finishedOn"] > now:
        raise ValueError(ERROR)
    weak = sorted(key for key in COMPLETENESS if not state["completeness"][key])
    if weak and policy == "strict":
        raise ValueError(ERROR)
    return {
        "state": "judged",
        "stage": "policy",
        "stages": list(STAGES[:6]),
        "policy": policy,
        "name": state["name"],
        "sha512": state["sha512"],
        "weak": weak,
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "name": "",
        "weak": [],
        "digest": "",
    }


def run_provenance(document, expected, trusted, pinned, dist, policy=DEFAULT_POLICY, now=0):
    """Walk attestation, subject, builder, materials, integrity, policy and verdict."""
    try:
        parsed = parse_attestation(document)
    except ValueError:
        return _reject("attestation", "malformed_attestation")
    try:
        subject = check_subject(parsed, expected)
    except ValueError:
        return _reject("subject", "subject_mismatch")
    try:
        builder = check_builder(subject, trusted)
    except ValueError:
        return _reject("builder", "builder_denied")
    try:
        materials = check_materials(builder, pinned)
    except ValueError:
        return _reject("materials", "material_mismatch")
    try:
        integrity = check_integrity(materials, dist)
    except ValueError:
        return _reject("integrity", "integrity_mismatch")
    try:
        judged = judge_policy(integrity, policy, now)
    except ValueError:
        return _reject("policy", "policy_denied")
    joined = f"{judged['name']}={judged['sha512']}"
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "name": judged["name"],
        "weak": list(judged["weak"]),
        "digest": hashlib.sha256(joined.encode("ascii")).hexdigest(),
    }