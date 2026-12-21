"""P8 1a: the redesigned dashboard keeps every hook its script depends on.

The page script finds its elements by ID and a few structural classes. A layout
change that drops one breaks a feature silently, so this test fails instead.
"""

import re
from pathlib import Path

PAGE = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
MARKUP, SCRIPT = PAGE.split("<script>")[0], PAGE.split("<script>")[-1]
IDS = re.findall(r'\bid="([^"]+)"', MARKUP)


def test_every_element_the_script_uses_exists_exactly_once():
    used = set(re.findall(r'byId\("([^"]+)"\)', SCRIPT))
    assert len(used) >= 80
    assert sorted(i for i in used if IDS.count(i) != 1) == []


def test_no_duplicate_ids_anywhere():
    assert sorted({i for i in IDS if IDS.count(i) > 1}) == []


def test_structural_hooks_are_present():
    rows = re.findall(r'class="case-row[^"]*" data-case="([^"]+)"[^>]*role="option" tabindex="0"', MARKUP)
    assert rows == ["SOC-LAB-001", "SOC-001"]
    assert 'role="listbox"' in MARKUP
    assert MARKUP.count('class="pipeline-step"') == 5
    assert MARKUP.count("suggestion-button") == 4
    assert 'id="copilot-form"' in MARKUP and 'type="submit"' in MARKUP


def test_page_loads_nothing_from_other_sites():
    # Fonts come from the operator's machine if installed; no third-party requests.
    assert "fonts.googleapis" not in PAGE and "<link" not in MARKUP
    assert not re.search(r'<script[^>]+src=', PAGE)
    assert not re.search(r'(src|href)="https?://', MARKUP)


def test_header_shows_and_clears_the_signed_in_user():
    assert 'id="header-user"' in MARKUP
    sso = SCRIPT.split("// ---------------- Keycloak sign-in (P7 step 3c)")[1]
    assert sso.count('byId("header-user").textContent') == 2
