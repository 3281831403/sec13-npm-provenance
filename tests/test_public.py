"""Public smoke tests for npm provenance admission."""

from __future__ import annotations

import base64
import hashlib

import pytest

from npmprov import (
    STAGES,
    check_builder,
    check_integrity,
    check_materials,
    check_subject,
    judge_policy,
    package_ref,
    parse_attestation,
    profile,
    run_provenance,
)

PACKAGE = "left-pad"
VERSION = "1.3.0"
SCOPED = "@acme/core"
SHA512 = "a" * 128
SHA1 = "b" * 40
SOURCE = "git+https://github.com/acme/left-pad@refs/tags/v1.3.0"
BUILDER = "https://github.com/npm/cli/gha/v2"
BUILD_TYPE = "https://github.com/npm/cli/gha/v2"
TARBALL = "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
EXPECTED = {"package": PACKAGE, "version": VERSION, "sha512": SHA512}
TRUSTED = [BUILDER]
PINS = {SOURCE: SHA1}


def integrity_for(digest=SHA512):
    return "sha512-" + base64.b64encode(bytes.fromhex(digest)).decode("ascii")


def dist(integrity=None, shasum=SHA1, tarball=TARBALL):
    return {"integrity": integrity or integrity_for(), "shasum": shasum, "tarball": tarball}


def subject(name=None, digest=SHA512):
    return {"name": name or package_ref(PACKAGE, VERSION), "digest": {"sha512": digest}}


def attestation(
    subjects=None,
    builder=BUILDER,
    build=BUILD_TYPE,
    materials=None,
    source_uri=SOURCE,
    source_digest=SHA1,
    started=10,
    finished=20,
    completeness=None,
    kind="https://slsa.dev/provenance/v0.2",
):
    if subjects is None:
        subjects = [subject()]
    if materials is None:
        materials = [(SOURCE, SHA1)]
    if completeness is None:
        completeness = {"parameters": True, "environment": True, "materials": True}
    return {
        "predicateType": kind,
        "subject": list(subjects),
        "predicate": {
            "buildType": build,
            "builder": {"id": builder},
            "invocation": {
                "configSource": {"uri": source_uri, "digest": {"sha1": source_digest}},
                "parameters": {"target": "registry"},
            },
            "materials": [{"uri": uri, "digest": {"sha1": digest}} for uri, digest in materials],
            "metadata": {
                "buildInvocationId": "inv-1",
                "buildStartedOn": started,
                "buildFinishedOn": finished,
                "completeness": dict(completeness),
            },
        },
    }


def chain(document=None, expected=None, pinned=None):
    state = check_subject(parse_attestation(document or attestation()), expected or EXPECTED)
    state = check_builder(state, TRUSTED)
    return check_materials(state, pinned or PINS)


def test_profile_refs_and_attestation_type():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["predicate_type"] == "https://slsa.dev/provenance/v0.2"
    assert front["max_materials"] == 12
    assert front["completeness_keys"] == ["parameters", "environment", "materials"]

    assert package_ref(PACKAGE, VERSION) == "pkg:npm/left-pad@1.3.0"
    assert package_ref(SCOPED, VERSION) == "pkg:npm/@acme/core@1.3.0"
    for bad in ("", "@scope", "@", "caf\u00e9"):
        with pytest.raises(ValueError):
            package_ref(bad, VERSION)

    parsed = parse_attestation(attestation())
    assert parsed["state"] == "attestation" and parsed["stages"] == list(STAGES[:1])
    assert parsed["buildInvocationId"] == "inv-1"
    for kind in (
        "https://slsa.dev/provenance/v0.1",
        "https://slsa.dev/provenance/",
        "https://example.com/provenance/v0.2",
    ):
        with pytest.raises(ValueError):
            parse_attestation(attestation(kind=kind))
    with pytest.raises(ValueError):
        parse_attestation(dict(attestation(), extra="x"))
    with pytest.raises(ValueError):
        parse_attestation(attestation(subjects=[]))


def test_subject_names_scope_and_digest():
    state = parse_attestation(attestation())
    checked = check_subject(state, EXPECTED)
    assert checked["state"] == "subject" and checked["stages"] == list(STAGES[:2])
    assert checked["name"] == "pkg:npm/left-pad@1.3.0" and checked["sha512"] == SHA512

    scoped = attestation(subjects=[subject(package_ref(SCOPED, VERSION))])
    assert check_subject(parse_attestation(scoped), dict(EXPECTED, package=SCOPED))["name"] == "pkg:npm/@acme/core@1.3.0"

    for bad in (
        attestation(subjects=[subject(package_ref(PACKAGE, "1.3.1"))]),
        attestation(subjects=[subject(package_ref(PACKAGE, VERSION).upper())]),
        attestation(subjects=[subject(package_ref(SCOPED, VERSION))]),
        attestation(subjects=[subject(), subject()]),
        attestation(subjects=[{"name": package_ref(PACKAGE, VERSION), "digest": {"sha1": SHA1}}]),
        attestation(subjects=[subject(digest=SHA512.upper())]),
    ):
        with pytest.raises(ValueError):
            check_subject(parse_attestation(bad), EXPECTED)

    tail = SHA512[:-8] + ("00000000" if SHA512[-8:] != "00000000" else "11111111")
    with pytest.raises(ValueError):
        check_subject(parse_attestation(attestation(subjects=[subject(digest=tail)])), EXPECTED)
    with pytest.raises(ValueError):
        check_subject(state, dict(EXPECTED, sha512=SHA512[:64]))


def test_builder_and_build_type():
    state = check_subject(parse_attestation(attestation()), EXPECTED)
    checked = check_builder(state, TRUSTED)
    assert checked["state"] == "builder" and checked["stages"] == list(STAGES[:3])
    assert checked["builderId"] == BUILDER and checked["buildType"] == BUILD_TYPE

    for builder in (BUILDER + "/x", "https://evil.example/" + BUILDER, BUILDER.upper()):
        with pytest.raises(ValueError):
            check_builder(check_subject(parse_attestation(attestation(builder=builder)), EXPECTED), TRUSTED)
    with pytest.raises(ValueError):
        check_builder(state, "https://github.com/npm/cli/gha/v2")
    with pytest.raises(ValueError):
        check_builder(state, [])
    with pytest.raises(ValueError):
        check_builder(check_subject(parse_attestation(attestation(build="https://example.com/build")), EXPECTED), TRUSTED)


def test_materials_and_config_source():
    checked = chain()
    assert checked["state"] == "materials" and checked["stages"] == list(STAGES[:4])
    assert checked["materials"] == PINS
    assert checked["source"] == SOURCE

    with pytest.raises(ValueError):
        chain(pinned=dict(PINS, **{"git+https://github.com/acme/other": SHA1}))
    with pytest.raises(ValueError):
        chain(pinned={SOURCE: SHA1[:-1] + ("0" if SHA1[-1] != "0" else "1")})
    with pytest.raises(ValueError):
        chain(document=attestation(source_uri="git+https://github.com/acme/other"))
    with pytest.raises(ValueError):
        chain(document=attestation(source_digest="c" * 40))
    with pytest.raises(ValueError):
        chain(document=attestation(materials=[(SOURCE, SHA1), (SOURCE, "c" * 40)]))
    with pytest.raises(ValueError):
        chain(document=attestation(materials=[]))


def test_integrity_policy_and_verdict():
    state = chain()
    checked = check_integrity(state, dist())
    assert checked["state"] == "integrity" and checked["stages"] == list(STAGES[:5])
    assert checked["sha512"] == SHA512 and checked["shasum"] == SHA1

    for bad_dist in (
        dist(integrity=integrity_for(SHA512[:-2] + "00")),
        dist(integrity="sha1-" + base64.b64encode(bytes.fromhex(SHA1)).decode("ascii")),
        dist(integrity="sha512-" + base64.b64encode(bytes.fromhex(SHA512)).decode("ascii") + "\n"),
        dist(shasum="A" * 40),
        dist(tarball="https://evil.example/payload.tgz"),
    ):
        with pytest.raises(ValueError):
            check_integrity(state, bad_dist)

    judged = judge_policy(checked, "relaxed", now=20)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:6])
    assert judged["weak"] == []

    partial = check_integrity(chain(document=attestation(completeness={"parameters": False, "environment": True, "materials": True})), dist())
    assert judge_policy(partial, "relaxed", now=20)["weak"] == ["parameters"]
    with pytest.raises(ValueError):
        judge_policy(partial, "strict", now=20)
    with pytest.raises(ValueError):
        judge_policy(checked, "relaxed", now=19)
    with pytest.raises(ValueError):
        judge_policy(checked, "loose", now=20)

    out = run_provenance(attestation(), EXPECTED, TRUSTED, PINS, dist(), "relaxed", now=20)
    assert out["state"] == "accepted" and out["stages"] == list(STAGES)
    assert out["name"] == "pkg:npm/left-pad@1.3.0" and out["weak"] == []
    assert out["digest"] == hashlib.sha256(f"pkg:npm/left-pad@1.3.0={SHA512}".encode("ascii")).hexdigest()

    refused = run_provenance(attestation(), EXPECTED, TRUSTED, PINS, dist(), "relaxed", now=19)
    assert refused["state"] == "rejected" and refused["stage"] == "policy"
    assert refused["stages"] == list(STAGES[:6])
    assert refused["name"] == "" and refused["digest"] == ""