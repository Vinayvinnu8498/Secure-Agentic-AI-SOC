"""P9 step 3b: Sigma matcher semantics and the pinned rule set."""
import base64
import json

import pytest

import sigma_baseline as sb


def rule(detection, condition="selection"):
    return sb.compile_rule({"id": "t", "title": "t", "author": "a", "level": "high",
                            "detection": dict(detection, condition=condition)})


def hit(compiled, command_line):
    return bool(sb.match(command_line, rules=(compiled,)))


def test_plain_value_is_case_insensitive_whole_field_with_wildcards():
    r = rule({"selection": {"CommandLine": "whoami*"}})
    assert hit(r, "WHOAMI /all") and not hit(r, "cmd /c whoami")
    exact = rule({"selection": {"CommandLine": "a?c"}})
    assert hit(exact, "abc") and not hit(exact, "abbc")
    literal = rule({"selection": {"CommandLine|contains": r"x\*y"}})
    assert hit(literal, "x*y") and not hit(literal, "xzzy")


def test_contains_startswith_endswith_and_value_lists():
    r = rule({"selection": {"CommandLine|contains": ["-enc ", "-encodedcommand"]}})
    assert hit(r, "powershell -EncodedCommand AAA") and not hit(r, "powershell -nop")
    s = rule({"selection": {"Image|endswith": "\\certutil.exe"}})
    assert hit(s, "certutil -hashfile x") and not hit(s, "notcertutil.exe -x")
    b = rule({"selection": {"CommandLine|startswith": "net "}})
    assert hit(b, "net user") and not hit(b, "dotnet user")


def test_all_modifier_needs_every_value():
    r = rule({"selection": {"CommandLine|contains|all": ["delete", "shadows"]}})
    assert hit(r, "vssadmin delete shadows /all") and not hit(r, "vssadmin list shadows")


def test_fields_in_one_selection_are_and_and_list_of_maps_is_or():
    r = rule({"selection": [{"Image|endswith": "\\reg.exe", "CommandLine|contains": " add "},
                            {"CommandLine|contains": "Set-ItemProperty"}]})
    assert hit(r, "reg add HKLM\\x /f") and hit(r, "powershell Set-ItemProperty x")
    assert not hit(r, "reg query HKLM\\x")


def test_windash_accepts_slash_and_unicode_dashes():
    r = rule({"selection": {"CommandLine|windash|contains": " -decode "}})
    for line in ("certutil -decode a b", "certutil /decode a b", "certutil \u2013decode a b"):
        assert hit(r, line), line
    assert not hit(r, "certutil decode a b")


def test_base64offset_finds_value_at_any_alignment():
    r = rule({"selection": {"CommandLine|base64offset|contains": "IEX"}})
    for pad in ("", "a", "ab"):
        encoded = base64.b64encode((pad + "IEX (x)").encode()).decode()
        assert hit(r, f"powershell -e {encoded}"), pad
    assert not hit(r, "powershell -e " + base64.b64encode(b"Get-Date").decode())


def test_regex_is_case_sensitive_unless_i():
    r = rule({"selection": {"CommandLine|re": r"\s-e(nc)?\s"}})
    assert hit(r, "powershell -enc AAA") and not hit(r, "powershell -ENC AAA")
    ri = rule({"selection": {"CommandLine|re|i": r"\s-e(nc)?\s"}})
    assert hit(ri, "powershell -ENC AAA")


def test_null_means_absent_or_empty():
    r = rule({"selection": {"Image|endswith": "\\cmd.exe"}, "filter": {"CommandLine": None}},
             "selection and not filter")
    assert hit(r, "cmd.exe /c dir")


@pytest.mark.parametrize("condition,line,expected", [
    ("selection_a and not filter", "net user x", True),
    ("selection_a and not filter", "net user x /domain", False),
    ("1 of selection_*", "whoami", True),
    ("all of selection_*", "net user x", False),
    ("(selection_a or selection_b) and not filter", "whoami", True),
    ("1 of them", "net user x /domain", True),
])
def test_conditions(condition, line, expected):
    r = rule({"selection_a": {"CommandLine|startswith": "net "},
              "selection_b": {"CommandLine|startswith": "whoami"},
              "filter": {"CommandLine|contains": "/domain"}}, condition)
    assert hit(r, line) is expected


@pytest.mark.parametrize("detection,condition", [
    ({"selection": {"ParentImage|endswith": "\\x.exe"}}, "selection"),
    ({"selection": {"CommandLine|cased": "x"}}, "selection"),
    ({"selection": ["keyword"]}, "selection"),
    ({"selection": {"CommandLine": "x"}}, "selection | count() > 3"),
    ({"selection": {"CommandLine": "x"}}, "missing"),
])
def test_unsupported_rules_are_rejected_not_guessed(detection, condition):
    with pytest.raises(sb.SigmaRuleError):
        rule(detection, condition)


def test_image_is_derived_from_the_first_token():
    assert sb.event_from_command_line("certutil -x")["Image"] == "C:\\Windows\\System32\\certutil.exe"
    event = sb.event_from_command_line('"C:\\Tools\\PsExec64.exe" \\\\[HOST_1] cmd')
    assert event["Image"] == "C:\\Tools\\PsExec64.exe" and event["OriginalFileName"] == "PsExec64.exe"


def test_pinned_rule_set_is_complete_attributed_and_compiles():
    data = json.loads(sb.DEFAULT_RULES.read_text(encoding="utf-8"))
    assert data["source"]["tag"] == "r2026-07-01"
    assert data["source"]["commit"] == "552f3fee420ef232a8e5790c4fae591847e32347"
    assert "Detection Rule License" in data["licence"]
    assert data["kept"] == len(data["rules"]) == len(sb.load_rules()) == 689
    assert sum(data["skipped"].values()) == 493
    assert all(r["author"] and r["level"] in {"medium", "high", "critical"} for r in data["rules"])
    assert all(r["status"] in {"stable", "test"} for r in data["rules"])


def test_real_rules_behave_sensibly_on_well_known_lines():
    assert sb.match("vssadmin delete shadows /all /quiet")
    assert sb.match("rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump 624 C:\\Temp\\l.dmp full")
    assert not sb.match("notepad.exe C:\\notes.txt")
    first = sb.match("vssadmin delete shadows /all /quiet")[0]
    assert set(first) == {"id", "title", "author", "level"} and first["author"]
