"""Release metadata must remain consistent across application and container artifacts."""
import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

from app.version import __version__


ROOT = Path(__file__).resolve().parents[1]


def test_docker_image_version_default_matches_application_version():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^ARG SCOPEFORGE_VERSION=(\S+)$", dockerfile, re.MULTILINE)
    assert match, "Dockerfile must define the image version build argument"
    assert match.group(1) == __version__


def test_docker_base_image_is_pinned_to_verified_multi_platform_digest():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^FROM (python:3\\.11-alpine3\\.25@sha256:[0-9a-f]{64})$", dockerfile, re.MULTILINE)
    assert match, "Dockerfile must pin the Python 3.11 Alpine base image to a full SHA-256 multi-platform manifest digest"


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
    assert 'pip-audit --requirement requirements.lock' in workflow
    assert 'pytest -q' in workflow
    assert '/health/ready' in workflow
    assert 'docker image inspect' in workflow
    assert '--tag "scopeforge:${GITHUB_REF_NAME}"' in workflow



def test_python_dependency_hash_lock_is_adopted_by_docker_and_ci():
    lock = ROOT / "requirements.lock"
    assert lock.is_file(), "Committed hash-locked requirements.lock is required"
    lock_text = lock.read_text(encoding="utf-8")
    package_lines = re.findall(r"(?m)^[A-Za-z0-9_.-]+==[^\\s\\\\]+", lock_text)
    assert len(package_lines) >= 20, "Expected a fully resolved direct and transitive dependency lock"
    assert lock_text.count("--hash=sha256:") >= len(package_lines), "Every locked dependency must have SHA-256 hashes"

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY requirements.lock ." in dockerfile
    assert "pip install --no-cache-dir --require-hashes -r requirements.lock" in dockerfile
    assert "requirements.txt" not in dockerfile

    tests = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    security = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    release = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "pip install --require-hashes -r requirements.lock" in tests
    assert "pip-audit --requirement requirements.lock" in security
    assert "pip install --require-hashes -r requirements.lock" in release
    assert "pip-audit --requirement requirements.lock" in release
    assert "cyclonedx-py requirements requirements.lock" in release


def test_tagged_release_workflow_generates_and_validates_full_container_sbom():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "uses: anchore/sbom-action@66cbf4bc1f1c0d2edc94016e65bc221b6bb0ad6c" in workflow
    assert "image: scopeforge:${{ github.ref_name }}" in workflow
    assert "format: cyclonedx-json" in workflow
    assert "scopeforge-container-sbom.cyclonedx.json" in workflow
    assert "upload-artifact: false" in workflow
    assert "upload-release-assets: false" in workflow
    assert 'sbom.get("bomFormat") != "CycloneDX"' in workflow
    assert 'not sbom["components"]' in workflow
    assert "dist/scopeforge-container-sbom.cyclonedx.json" in workflow


def test_tagged_release_workflow_packages_artifacts_and_verifies_checksums():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "bash scripts/package-release-source.sh" in workflow
    assert "docker save" in workflow
    assert "cyclonedx-py requirements requirements.lock" in workflow
    assert "scopeforge-container-sbom.cyclonedx.json" in workflow
    assert "SHA256SUMS" in workflow
    assert "sha256sum --check SHA256SUMS" in workflow
    assert "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in workflow
    assert "retention-days: 30" in workflow
    assert "if-no-files-found: error" in workflow


def test_tagged_release_workflow_generates_and_verifies_signed_provenance():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    assert "attestations: write" in workflow
    assert "artifact-metadata: write" in workflow
    assert "uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6" in workflow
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


def test_consumer_verification_script_accepts_valid_hashes_and_calls_expected_signer(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    artifact = tmp_path / "release.tar.gz"
    artifact.write_bytes(b"verified release payload")
    manifest = tmp_path / "SHA256SUMS"
    subprocess.run(
        ["sha256sum", artifact.name],
        cwd=tmp_path,
        check=True,
        text=True,
        stdout=manifest.open("w", encoding="utf-8"),
    )

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    record = tmp_path / "gh-args.txt"
    gh.write_text(
        "#!/bin/sh\necho gh \"$*\" >> \"$GH_ARGS_FILE\"\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    env["GH_ARGS_FILE"] = str(record)

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(artifact)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "gh attestation verify" in record.read_text(encoding="utf-8")
    assert "--signer-workflow SurajKrChauhan/scopeforge/.github/workflows/release-validation.yml" in record.read_text(encoding="utf-8")


def test_consumer_verification_script_rejects_tampered_artifact_before_attestation(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    artifact = tmp_path / "release.tar.gz"
    artifact.write_bytes(b"original")
    manifest = tmp_path / "SHA256SUMS"
    with manifest.open("w", encoding="utf-8") as output:
        subprocess.run(["sha256sum", artifact.name], cwd=tmp_path, check=True, text=True, stdout=output)
    artifact.write_bytes(b"tampered")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(artifact)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "SHA-256 verification failed" in result.stderr



def test_consumer_verification_script_rejects_artifact_not_listed_in_manifest(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    listed = tmp_path / "listed.tar.gz"
    listed.write_bytes(b"listed artifact")
    unlisted = tmp_path / "unlisted.tar.gz"
    unlisted.write_bytes(b"not in manifest")
    manifest = tmp_path / "SHA256SUMS"
    with manifest.open("w", encoding="utf-8") as output:
        subprocess.run(["sha256sum", listed.name], cwd=tmp_path, check=True, text=True, stdout=output)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "gh-was-called"
    gh = fake_bin / "gh"
    gh.write_text(
        f"#!/bin/sh\ntouch \"{marker}\"\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(unlisted)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "not listed in the checksum manifest" in result.stderr
    assert not marker.exists()



def test_consumer_verification_script_rejects_artifact_outside_manifest_directory(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    manifest_dir = tmp_path / "manifest"
    outside_dir = tmp_path / "outside"
    manifest_dir.mkdir()
    outside_dir.mkdir()
    listed = manifest_dir / "release.tar.gz"
    listed.write_bytes(b"release")
    outside = outside_dir / "release.tar.gz"
    outside.write_bytes(b"release")
    manifest = manifest_dir / "SHA256SUMS"
    with manifest.open("w", encoding="utf-8") as output:
        subprocess.run(["sha256sum", listed.name], cwd=manifest_dir, check=True, text=True, stdout=output)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "gh-was-called"
    gh = fake_bin / "gh"
    gh.write_text(f"#!/bin/sh\ntouch \"{marker}\"\n", encoding="utf-8")
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(outside)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "stored beside the checksum manifest" in result.stderr
    assert not marker.exists()


def test_consumer_verification_script_propagates_attestation_failure(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    artifact = tmp_path / "release.tar.gz"
    artifact.write_bytes(b"valid checksum, invalid provenance")
    manifest = tmp_path / "SHA256SUMS"
    with manifest.open("w", encoding="utf-8") as output:
        subprocess.run(["sha256sum", artifact.name], cwd=tmp_path, check=True, text=True, stdout=output)

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "gh-args.txt"
    gh = fake_bin / "gh"
    gh.write_text(
        "#!/bin/sh\necho \"$*\" > \"$GH_ARGS_FILE\"\nexit 23\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    env["GH_ARGS_FILE"] = str(marker)

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(artifact)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 23
    assert "attestation verify" in marker.read_text(encoding="utf-8")
    assert "All supplied artifacts passed" not in result.stdout


def test_release_consumer_instructions_include_container_sbom():
    process = (ROOT / "docs" / "release-process.md").read_text(encoding="utf-8")
    assert "scopeforge-container-sbom.cyclonedx.json" in process

def test_all_github_workflow_actions_are_pinned_to_full_commit_shas():
    workflows = ROOT / ".github" / "workflows"
    action_pattern = re.compile(r"^\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)", re.MULTILINE)
    references = []
    for workflow in sorted(workflows.glob("*.yml")):
        content = workflow.read_text(encoding="utf-8")
        references.extend((workflow.name, action, ref) for action, ref in action_pattern.findall(content))
    assert references, "Expected GitHub Actions references in workflow files"
    unpinned = [f"{filename}: {action}@{ref}" for filename, action, ref in references if not re.fullmatch(r"[0-9a-f]{40}", ref)]
    assert not unpinned, "Every external GitHub Action must use a full 40-character commit SHA: " + ", ".join(unpinned)



def test_release_workflow_uses_structural_source_archive_validator():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    validator = (ROOT / "scripts" / "validate-release-source.py").read_text(encoding="utf-8")
    assert 'python scripts/validate-release-source.py "dist/scopeforge-${version}-source.tar.gz"' in workflow
    assert "PRIVATE KEY" in validator
    assert "member.isfile() or member.isdir()" in validator
    assert "FORBIDDEN_SUFFIXES" in validator


def _write_tar(path, entries):
    with tarfile.open(path, "w:gz") as archive:
        for name, payload, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                archive.addfile(info)
            else:
                data = payload if isinstance(payload, bytes) else payload.encode()
                info.size = len(data)
                archive.addfile(info, __import__("io").BytesIO(data))


def test_release_source_validator_accepts_normal_source_archive(tmp_path):
    archive = tmp_path / "source.tar.gz"
    _write_tar(archive, [("scopeforge/", "", "dir"), ("scopeforge/app.py", "print('ok')", "file")])
    result = subprocess.run(
        ["python", str(ROOT / "scripts" / "validate-release-source.py"), str(archive)],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr


def test_release_source_validator_rejects_symlink_and_private_key_content(tmp_path):
    for entries in (
        [("scopeforge/link", "../outside", "symlink")],
        [("scopeforge/config.txt", "-----BEGIN PRIVATE KEY-----\\nsecret\\n-----END PRIVATE KEY-----", "file")],
        [("scopeforge/.env.production", "SECRET=value", "file")],
        [("../escape.txt", "unsafe", "file")],
    ):
        archive = tmp_path / "unsafe.tar.gz"
        _write_tar(archive, entries)
        result = subprocess.run(
            ["python", str(ROOT / "scripts" / "validate-release-source.py"), str(archive)],
            capture_output=True, text=True, check=False,
        )
        assert result.returncode != 0
        assert "Release source archive validation failed" in result.stderr


def test_consumer_verifier_rejects_symlinked_artifact_and_manifest_paths(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    real_file = tmp_path / "real.tar.gz"
    real_file.write_bytes(b"real payload")
    artifact = tmp_path / "release.tar.gz"
    artifact.symlink_to(real_file)
    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text("0" * 64 + "  release.tar.gz\n", encoding="utf-8")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "gh-called"
    gh = fake_bin / "gh"
    gh.write_text(f'#!/bin/sh\ntouch "{marker}"\n', encoding="utf-8")
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(artifact)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "symlink" in result.stderr.lower()
    assert not marker.exists()


def test_consumer_verifier_rejects_checksum_manifest_path_traversal(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")

    artifact = tmp_path / "release.tar.gz"
    artifact.write_bytes(b"payload")
    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text("0" * 64 + "  ../outside\n", encoding="utf-8")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text("#!/bin/sh\\nexit 99\\n", encoding="utf-8")
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(artifact)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "Invalid checksum manifest entry" in result.stderr



def test_release_and_ci_workflows_use_least_privilege_permissions():
    release = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    tests = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    security = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read\n\njobs:" in release
    assert "    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n      artifact-metadata: write" in release
    assert "permissions:\n  contents: read" in tests
    assert "permissions:\n  contents: read" in security
    assert "security-events: write" in security
    assert "id-token: write" not in tests + security
    assert "contents: write" not in release + tests + security


def test_consumer_verifier_rejects_symlinked_checksum_manifest(tmp_path):
    if not shutil.which("bash") or not shutil.which("sha256sum"):
        import pytest
        pytest.skip("bash and sha256sum are required for this integration test")
    target = tmp_path / "real-manifest"
    target.write_text("0" * 64 + "  artifact.tar.gz\n", encoding="utf-8")
    manifest = tmp_path / "SHA256SUMS"
    manifest.symlink_to(target)
    artifact = tmp_path / "artifact.tar.gz"
    artifact.write_bytes(b"payload")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh = fake_bin / "gh"
    gh.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    gh.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "verify-release-artifacts.sh"),
         "--checksums", str(manifest), str(artifact)],
        env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode != 0
    assert "symlink" in result.stderr.lower()



def test_release_artifact_upload_is_run_and_attempt_qualified():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    assert "github.run_id" in workflow
    assert "github.run_attempt" in workflow
    assert "retention-days: 30" in workflow
    assert "include-hidden-files: false" in workflow
    assert "if-no-files-found: error" in workflow


def test_release_consumer_docs_download_exact_run_artifact_and_verify_manifest_separately():
    process = (ROOT / "docs" / "release-process.md").read_text(encoding="utf-8")
    assert "gh run view RUN_ID" in process
    assert "gh run download RUN_ID" in process
    assert "attempt-ATTEMPT-release-candidate" in process
    assert "--checksums release-artifacts/SHA256SUMS" in process
    assert "gh attestation verify release-artifacts/SHA256SUMS" in process
    assert "not as a payload file" in process


def test_release_source_packaging_is_byte_reproducible_for_same_commit(tmp_path):
    if not shutil.which("bash") or not shutil.which("git") or not shutil.which("gzip"):
        import pytest
        pytest.skip("bash, git and gzip are required for this integration test")
    repo = tmp_path / "source"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "ScopeForge Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "scopeforge-test@example.invalid"], check=True)
    (repo / "tracked.txt").write_text("stable source content\\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "tracked.txt"], check=True)
    fixed_env = os.environ.copy()
    fixed_env.update({"GIT_AUTHOR_DATE": "2024-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2024-01-01T00:00:00Z"})
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "fixture"], check=True, env=fixed_env)
    script = ROOT / "scripts" / "package-release-source.sh"
    archives = [tmp_path / "first.tar.gz", tmp_path / "second.tar.gz"]
    for destination in archives:
        subprocess.run(["bash", str(script), "1.2.3", str(destination)], cwd=repo, check=True, capture_output=True, text=True)
    assert archives[0].read_bytes() == archives[1].read_bytes()


def test_release_workflow_records_source_revision_in_image_metadata():
    workflow = (ROOT / ".github" / "workflows" / "release-validation.yml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert '--build-arg "SCOPEFORGE_REVISION=$GITHUB_SHA"' in workflow
    assert 'org.opencontainers.image.revision="${SCOPEFORGE_REVISION}"' in dockerfile
    assert 'org.opencontainers.image.revision' in workflow
    assert 'bash scripts/package-release-source.sh' in workflow


def test_dependency_lock_freshness_workflow_is_scheduled_and_hash_enforced():
    workflow = (ROOT / ".github" / "workflows" / "dependency-lock-freshness.yml").read_text(encoding="utf-8")
    assert 'cron: "37 4 * * 3"' in workflow
    assert '"requirements.txt"' in workflow
    assert '"requirements.lock"' in workflow
    assert '"pip==25.3"' in workflow
    assert '"pip-tools==7.5.2"' in workflow
    assert "/tmp/requirements.lock.generated" in workflow
    assert "cmp --silent /tmp/requirements.lock.committed" in workflow
    assert "--output-file=LOCKFILE" in workflow
    assert "--generate-hashes" in workflow
    assert "pip install --require-hashes -r requirements.lock" in workflow
    assert "permissions:\n  contents: read" in workflow
