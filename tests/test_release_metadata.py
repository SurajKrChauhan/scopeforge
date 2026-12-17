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


def test_tagged_release_workflow_validates_version_notes_security_and_readiness():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert 'tags:' in workflow
    assert 'vMAJOR.MINOR.PATCH' in workflow
    assert 'from app.version import __version__' in workflow
    assert 'CHANGELOG.md must contain' in workflow
    assert 'pip-audit --requirement requirements.txt' in workflow
    assert 'pytest -q' in workflow
    assert '/health/ready' in workflow
    assert 'docker image inspect' in workflow


def test_tagged_release_workflow_packages_artifacts_and_verifies_checksums():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "git archive --format=tar.gz" in workflow
    assert "docker save" in workflow
    assert "cyclonedx-py requirements requirements.txt" in workflow
    assert "SHA256SUMS" in workflow
    assert "sha256sum --check SHA256SUMS" in workflow
    assert "actions/upload-artifact@v7" in workflow
    assert "retention-days: 30" in workflow
    assert "if-no-files-found: error" in workflow


def test_tagged_release_workflow_generates_and_verifies_signed_provenance():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    assert "attestations: write" in workflow
    assert "artifact-metadata: write" in workflow
    assert "uses: actions/attest@v4" in workflow
    assert "subject-path: dist/*" in workflow
    assert "gh attestation verify" in workflow
    assert "--signer-workflow" in workflow


def test_consumer_verification_script_checks_hashes_and_expected_signer():
    script = (ROOT / "scripts" / "verify-release-artifacts.sh").read_text(encoding="utf-8")
    assert "sha256sum --check --status" in script
    assert "gh attestation verify" in script
    assert "--signer-workflow" in script
    assert "SurajKrChauhan/scopeforge" in script
    assert "SHA-256 verification failed" in script
    assert "All supplied artifacts passed" in script


def test_consumer_verification_script_fails_closed_on_missing_tools_and_inputs():
    script = (ROOT / "scripts" / "verify-release-artifacts.sh").read_text(encoding="utf-8")
    assert 'command -v gh' in script
    assert 'command -v sha256sum' in script
    assert 'Artifact not found' in script
    assert 'Checksum manifest not found' in script
