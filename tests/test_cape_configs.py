import json
from pathlib import Path

import pytest

from maasspec.engine import MAX_REPORT_BYTES, analyze_path

PAYLOAD = "ab" * 32
CONFIG_SHA = "11" * 32
REPORT = {
    "malfamily": "lumma",
    "CAPE": {
        "payloads": [{"sha256": PAYLOAD, "md5": "cd" * 16, "cape_type": "Example Payload"}],
        "configs": [
            {
                "ExampleRAT": {
                    "CNCs": [
                        "c2.example.test:443",
                        "https://panel.example.test/gate",
                        "93.184.216.34:8080",
                        "10.0.0.7:80",
                    ],
                    "Key": "0123456789abcdef",
                    "Mutex": "ExampleMutex_01",
                    "Version": "1.2",
                    "Contact": "ops@example.test",
                    "Nested": {"Campaign": "spring-26", "Notes": "nothing to see"},
                },
                "_associated_config_hashes": [
                    {"sha256": CONFIG_SHA, "md5": "22" * 16, "sha1": "33" * 20, "sha512": "x"},
                ],
            }
        ],
    },
}


def _analyze(tmp_path: Path, report: dict, name: str = "report.json"):
    path = tmp_path / name
    path.write_text(json.dumps(report), encoding="utf-8")
    return analyze_path(path)


def _kinds(spectrum) -> set[tuple[str, str | None]]:
    return {(f.type, f.subtype) for f in spectrum.findings}


def test_parser_output_becomes_findings_with_a_family_claim(tmp_path: Path) -> None:
    spectrum = _analyze(tmp_path, REPORT)
    assert spectrum.input.type == "cape_report"
    family = spectrum.summary.family
    assert (family.name, family.confidence, family.method) == ("ExampleRAT", 0.6, "cape_parser")
    kinds = _kinds(spectrum)
    assert {
        ("config", "cape_parser_config"),
        ("c2", "domain"),
        ("c2", "url"),
        ("c2", "ip_port"),
        ("crypto_material", "key"),
        ("config", "mutex"),
        ("config", "campaign"),
        ("config", "version"),
        ("credential_pattern", "email"),
        ("embedded_artifact", "cape_payload"),
    } <= kinds
    config = [f for f in spectrum.findings if "cape_config" in f.tags]
    assert config and all(f.confidence <= 0.6 for f in config)
    assert all({"sandbox", "cape"} <= set(f.tags) for f in config)
    assert all(f.proposed_grade is not None for f in config)


def test_c2_rows_keep_their_selectors_and_private_addresses_are_downgraded(tmp_path: Path) -> None:
    spectrum = _analyze(tmp_path, REPORT)
    c2 = {f.value: f for f in spectrum.findings if f.type == "c2"}
    assert set(c2) == {
        "c2.example.test:443",
        "https://panel.example.test/gate",
        "93.184.216.34:8080",
        "10.0.0.7:80",
    }
    assert {s.kind for s in c2["c2.example.test:443"].selectors} == {"domain", "domain_port"}
    assert {s.kind for s in c2["https://panel.example.test/gate"].selectors} == {"url", "domain"}
    public, private = c2["93.184.216.34:8080"], c2["10.0.0.7:80"]
    assert public.confidence == 0.6 and public.proposed_grade.information_credibility == "2"
    assert private.confidence <= 0.35 and "scope:private" in private.tags
    assert private.proposed_grade.information_credibility == "4"
    assert spectrum.summary.c2_count == 4


def test_the_payload_a_config_came_from_is_an_artifact_with_hash_selectors(tmp_path: Path) -> None:
    spectrum = _analyze(tmp_path, REPORT)
    artifacts = {a.id: a for a in spectrum.artifacts}
    assert artifacts["art_cape_config_1"].sha256 == CONFIG_SHA
    assert artifacts["art_cape_payload_1"].sha256 == PAYLOAD
    assert artifacts["art_cape_config_1"].description.endswith("Not fetched.")
    parsed = next(f for f in spectrum.findings if f.subtype == "cape_parser_config")
    assert {s.kind: s.value for s in parsed.selectors} == {"sha256": CONFIG_SHA, "md5": "22" * 16, "sha1": "33" * 20}
    assert parsed.source.artifact_id == "art_cape_config_1"
    key = next(f for f in spectrum.findings if f.subtype == "key")
    assert key.value == "0123456789abcdef" and key.source.section == "ExampleRAT.Key"


def test_parser_family_beats_malfamily_but_network_rows_keep_their_cap(tmp_path: Path) -> None:
    report = {**REPORT, "network": {"hosts": [{"ip": "93.184.216.35"}]}, "signatures": [{"name": "stealer_behavior"}]}
    spectrum = _analyze(tmp_path, report)
    assert spectrum.summary.family.name == "ExampleRAT"
    network = [f for f in spectrum.findings if "cape" in f.tags and "cape_config" not in f.tags and f.type in {"c2", "behavior"}]
    assert network and all(f.confidence <= 0.45 for f in network)


def test_the_family_comes_from_detections_in_either_shape(tmp_path: Path) -> None:
    base = {"signatures": [{"name": "stealer_behavior"}]}
    for detections in ([{"family": " ExampleRAT ", "details": [{"Yara": PAYLOAD}]}], "ExampleRAT"):
        family = _analyze(tmp_path, {**base, "detections": detections}).summary.family
        assert (family.name, family.confidence, family.method) == ("ExampleRAT", 0.5, "cape_detections")
    old = _analyze(tmp_path, {**base, "malfamily": "lumma"}).summary.family
    assert (old.name, old.method) == ("lumma", "cape_malfamily")
    both = _analyze(tmp_path, {**base, "detections": [{"family": "ExampleRAT"}], "malfamily": "lumma"})
    assert both.summary.family.name == "ExampleRAT"
    for odd in ([], [{"family": None}, "text", {"details": []}], {"family": "x"}, 7, ""):
        assert _analyze(tmp_path, {**base, "detections": odd}).summary.family is None


def test_more_than_one_detected_family_is_said_and_a_parser_family_still_wins(tmp_path: Path) -> None:
    detections = [{"family": "ExampleRAT"}, {"family": "OtherRAT"}, {"family": "ExampleRAT"}]
    spectrum = _analyze(tmp_path, {"signatures": [{"name": "x"}], "detections": detections})
    assert spectrum.summary.family.name == "ExampleRAT"
    assert [e.message for e in spectrum.errors] == [
        "CAPE detected 2 families: ExampleRAT, OtherRAT. The family claim is the first."
    ]
    assert _analyze(tmp_path, {**REPORT, "detections": "OtherRAT"}).summary.family.method == "cape_parser"


def test_a_report_with_only_a_cape_section_is_recognised(tmp_path: Path) -> None:
    spectrum = _analyze(tmp_path, {"CAPE": {"configs": [{"Tiny": {"C2": "c2.example.test"}}]}})
    assert spectrum.input.type == "cape_report"
    assert ("c2", "domain") in _kinds(spectrum)


def test_odd_shapes_do_not_crash_and_stay_bounded(tmp_path: Path) -> None:
    deep: dict = {}
    cursor = deep
    for _ in range(12):
        cursor["Deeper"] = {}
        cursor = cursor["Deeper"]
    cursor["C2"] = "deep.example.test"
    report = {
        "CAPE": {
            "payloads": ["not a dict", {"sha256": "nope"}, {"sha256": PAYLOAD}],
            "configs": [
                "text",
                {"_only_hashes": []},
                {"Many": {f"Field{i}": f"value {i} https://h{i}.example.test/x" for i in range(400)}},
                {"Deep": deep},
                {"NotADict": ["a", "b"]},
            ],
        }
    }
    spectrum = _analyze(tmp_path, report)
    assert spectrum.input.type == "cape_report"
    assert len(spectrum.findings) < 450
    assert not any("deep.example.test" == f.normalized for f in spectrum.findings)
    assert [a.id for a in spectrum.artifacts if a.id.startswith("art_cape_payload")] == ["art_cape_payload_2"]


def test_a_report_larger_than_the_scan_window_is_read_whole(tmp_path: Path) -> None:
    report = {**REPORT, "behavior": {"processes": ["x" * 9_000_000]}}
    spectrum = _analyze(tmp_path, report)
    assert spectrum.input.type == "cape_report"
    assert spectrum.metadata["scan_window_truncated"] is False
    assert spectrum.summary.family.name == "ExampleRAT"


def test_large_json_that_is_not_a_report_stays_a_raw_file(tmp_path: Path) -> None:
    spectrum = _analyze(tmp_path, {"blob": "x" * 9_000_000}, name="big.json")
    assert spectrum.input.type == "sample"
    assert spectrum.metadata["scan_window_truncated"] is True


def test_the_report_size_cap_is_stated() -> None:
    assert MAX_REPORT_BYTES == 128 * 1024 * 1024


def _config_report(fields: dict) -> dict:
    return {"CAPE": {"configs": [{"ExampleRAT": fields}]}}


def test_field_names_are_matched_as_tokens_not_substrings(tmp_path: Path) -> None:
    spectrum = _analyze(
        tmp_path,
        _config_report(
            {
                "curl_path": "files.example.test",
                "ghost": "mirror.example.test",
                "aggregate": "pool.example.test",
                "keyboard": "layout-us",
            }
        ),
    )
    assert not [f for f in spectrum.findings if f.type in {"c2", "crypto_material"}]


def test_real_field_names_still_classify(tmp_path: Path) -> None:
    spectrum = _analyze(
        tmp_path,
        _config_report(
            {
                "C2": "one.example.test",
                "ServerURL": "two.example.test",
                "c2_hosts": ["three.example.test"],
                "gate": "four.example.test",
                "RC4Key": "0123456789abcdef",
                "xor_key": "k3y",
                "Passwords": ["hunter2"],
            }
        ),
    )
    domains = {f.value for f in spectrum.findings if f.type == "c2" and f.subtype == "domain"}
    assert domains == {f"{n}.example.test" for n in ("one", "two", "three", "four")}
    keys = {f.subtype for f in spectrum.findings if f.type == "crypto_material"}
    assert {"rc4key", "xor_key", "passwords"} <= keys


def test_a_private_url_in_a_config_is_scored_as_private(tmp_path: Path) -> None:
    spectrum = _analyze(
        tmp_path,
        _config_report({"C2": ["https://10.0.0.1/", "https://203.0.113.9/gate", "https://93.184.216.34/gate"]}),
    )
    by_value = {f.value: f for f in spectrum.findings if f.type == "c2"}
    for value in ("https://10.0.0.1/", "https://203.0.113.9/gate"):
        row = by_value[value]
        assert row.confidence <= 0.35 and "scope:private" in row.tags
        assert row.proposed_grade.information_credibility == "4"
    public = by_value["https://93.184.216.34/gate"]
    assert public.confidence == 0.6 and "scope:private" not in public.tags


def test_two_fields_with_the_same_short_name_keep_separate_context(tmp_path: Path) -> None:
    spectrum = _analyze(
        tmp_path,
        _config_report({"Primary": {"host": "a.example.test"}, "Backup": {"host": "b.example.test"}}),
    )
    config = next(f for f in spectrum.findings if f.subtype == "cape_parser_config")
    assert sorted(config.context.values()) == ["a.example.test", "b.example.test"]


@pytest.mark.parametrize("bad", ["http://[x", "http://[::1", "https://a\u2100.example.test/x", "93.184.216.34:\u00b2"])
def test_one_malformed_c2_does_not_blank_the_report(tmp_path: Path, bad: str) -> None:
    report = {**REPORT, "signatures": [{"name": "stealer_behavior"}]}
    clean = _analyze(tmp_path, report)
    report["CAPE"] = {**REPORT["CAPE"], "configs": [*REPORT["CAPE"]["configs"], {"OtherRAT": {"C2": [bad, "late.example.test"]}}]}
    spectrum = _analyze(tmp_path, report)
    assert not [e for e in spectrum.errors if e.severity == "error"]
    assert spectrum.summary.family == clean.summary.family
    values = {f.value for f in spectrum.findings}
    assert {f.value for f in clean.findings} | {"late.example.test"} <= values
    if bad.startswith("http"):
        kept = next(f for f in spectrum.findings if f.value == bad)
        assert [(s.kind, s.normalized) for s in kept.selectors] == [("url", bad.lower())]


def _warnings(spectrum) -> list[str]:
    return [e.message for e in spectrum.errors if e.severity == "warning"]


def test_every_cape_cap_that_trips_is_said(tmp_path: Path) -> None:
    def warned(section: dict) -> list[str]:
        return _warnings(_analyze(tmp_path, {"signatures": [{"name": "x"}], "CAPE": section}))

    hosts = [f"93.184.216.{i}:443" for i in range(1, 52)]
    assert warned({"configs": [{"A": {"C2": hosts[:50]}}]}) == []
    tail = " Later values were not emitted."
    assert warned({"configs": [{"A": {"C2": hosts}}]}) == [f"CAPE output hit a cap: 50 entries in one list.{tail}"]
    fields = {f"Field{i}": "v" for i in range(201)}
    assert warned({"configs": [{"A": fields}]}) == [f"CAPE output hit a cap: 200 values in one config.{tail}"]
    assert warned({"configs": [{"A": {"a": {"b": {"c": {"d": {"C2": "x.example.test"}}}}}}]}) == [
        f"CAPE output hit a cap: 4 levels of nesting.{tail}"
    ]
    many = {"configs": [{"A": {"Note": "v"}}] * 21, "payloads": [{"sha256": PAYLOAD}] * 51}
    assert warned(many) == [f"CAPE output hit a cap: 20 configs, 50 payloads.{tail}"]


def test_signatures_past_the_cap_are_said(tmp_path: Path) -> None:
    rows = [{"name": f"sig_{i}"} for i in range(41)]
    assert _warnings(_analyze(tmp_path, {"signatures": rows[:40]})) == []
    spectrum = _analyze(tmp_path, {"signatures": rows})
    assert _warnings(spectrum) == ["CAPE listed 41 signatures. Only the first 40 were read."]
    assert len(spectrum.findings) == 40


def test_a_network_value_with_a_control_character_is_skipped(tmp_path: Path) -> None:
    report = {"network": {"hosts": [{"ip": "1.2.3.4\x00x"}, {"ip": "198.51.100.7"}],
                          "dns": [{"request": "bad\x01.example.test"}, {"request": "good.example.test"}]}}
    spectrum = _analyze(tmp_path, report)
    values = [str(f.value) for f in spectrum.findings]
    assert not any("\x00" in v or "\x01" in v for v in values)
    assert "198.51.100.7" in values and "good.example.test" in values


def test_no_nul_reaches_a_spectrum_from_any_field(tmp_path: Path) -> None:
    report = {
        "malfamily": "F\x00x",
        "network": {"hosts": [{"ip": "198.51.100.7"}]},
        "signatures": [{"name": "sig\x00x", "description": "d\x00e", "severity": 2}],
        "CAPE": {"configs": [{"Fam\x00ily": {"C2": ["c2.example.test\x00x"], "Note": "n\x00ote"}}]},
    }
    spectrum = _analyze(tmp_path, report)
    text = spectrum.model_dump_json()
    assert "\\u0000" not in text and "\x00" not in text
    assert "\ufffd" in text or "\\ufffd" in text
