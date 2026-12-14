"""P6 task 5: the deployment guide only points at files and commands that exist."""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = (ROOT / "docs" / "DEPLOYMENT.md").read_text(encoding="utf-8")


def test_every_linked_document_exists():
    links = re.findall(r"\]\(([^)#:]+\.md)\)", GUIDE)
    assert links
    for link in links:
        assert (ROOT / "docs" / link).is_file(), link


def test_every_python_script_named_exists_with_its_subcommand():
    commands = re.findall(r"python (scripts\\\w+\.py|\w+\.py) (\w[\w-]*)", GUIDE)
    assert commands
    for script, sub in commands:
        path = ROOT / script.replace("\\", "/")
        assert path.is_file(), script
        if sub.startswith("-"):
            continue
        help_text = subprocess.run([sys.executable, str(path), "--help"], capture_output=True, text=True,
                                   cwd=ROOT, timeout=120, env={**os.environ, "SOC_SECRET_STORE": "off"}).stdout
        assert sub in help_text, f"{script} {sub}"


def test_ports_and_services_match_the_code_and_compose():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1:8765:8765" in compose and "--port 8766" in GUIDE and "--port 8765" in GUIDE
    assert "mcp_server:mcp.streamable_http_app --factory" in GUIDE and "main:app" in GUIDE


def test_readme_links_the_guide_and_states_the_rejected_summary():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/DEPLOYMENT.md" in readme and "**rejected**" in readme
