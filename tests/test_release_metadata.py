"""Release metadata must remain consistent across application and container artifacts."""
import re
from pathlib import Path

from app.version import __version__


ROOT = Path(__file__).resolve().parents[1]


def test_docker_image_version_default_matches_application_version():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^ARG SCOPEFORGE_VERSION=(\S+)$", dockerfile, re.MULTILINE)
    assert match, "Dockerfile must define the image version build argument"
    assert match.group(1) == __version__


def test_changelog_documents_current_development_version():
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"`{__version__}`" in changelog
    assert "## [Unreleased]" in changelog


def test_release_process_requires_tagged_release_and_deployment_smoke_checks():
    process = (ROOT / "docs" / "release-process.md").read_text(encoding="utf-8")
    assert "annotated Git tag" in process
    assert "GitHub Release" in process
    assert "/health/ready" in process
    assert "Do not publish a release" in process
