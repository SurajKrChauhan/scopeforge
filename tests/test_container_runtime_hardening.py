"""Static regression checks for the Docker Compose runtime security boundary."""
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def test_compose_container_runs_with_restricted_privileges_and_resources():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r"(?m)^\s+read_only:\s+true\s*$", compose)
    assert re.search(r"(?m)^\s+cap_drop:\s*$", compose)
    assert re.search(r"(?m)^\s+- ALL\s*$", compose)
    assert re.search(r"(?m)^\s+- no-new-privileges:true\s*$", compose)
    assert re.search(r"(?m)^\s+pids_limit:\s+128\s*$", compose)
    assert re.search(r"(?m)^\s+mem_limit:\s+512m\s*$", compose)
    assert re.search(r"(?m)^\s+cpus:\s+1\.0\s*$", compose)
    assert re.search(r"(?m)^\s+soft:\s+1024\s*$", compose)
    assert re.search(r"(?m)^\s+hard:\s+2048\s*$", compose)
    assert "/tmp:rw,noexec,nosuid,nodev,size=64m" in compose


def test_docker_image_uses_non_root_user_and_healthcheck():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^USER scopeforge\s*$", dockerfile)
    assert "HEALTHCHECK" in dockerfile
    assert "127.0.0.1:8000/health" in dockerfile


def test_container_image_vulnerability_workflow_builds_scans_and_gates_findings():
    workflow = (ROOT / ".github" / "workflows" / "container-image-scan.yml").read_text(encoding="utf-8")
    assert "pull_request:" in workflow
    assert "schedule:" in workflow
    assert "workflow_dispatch:" in workflow
    assert "arch: [amd64, arm64]" in workflow
    assert "docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a" in workflow
    assert "docker/setup-buildx-action@37fe631027851001ddb9b187196cc803df7f5f0e" in workflow
    assert "docker buildx build" in workflow
    assert '--platform "linux/${{ matrix.arch }}"' in workflow
    assert "Verify image architecture" in workflow
    assert "architecture=linux/" in workflow
    assert "matrix.arch" in workflow
    assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25" in workflow
    assert "version: v0.69.3" in workflow
    assert "format: sarif" in workflow
    assert "severity: CRITICAL,HIGH" in workflow
    assert "vuln-type: os,library" in workflow
    assert "ignore-unfixed: true" in workflow
    assert "github/codeql-action/upload-sarif@107d1bed955603d0450c957e04541fd3660ec063" in workflow
    assert "trivy image" in workflow
    assert "--exit-code 1" in workflow
    assert "security-events: write" in workflow


def test_dockerfile_applies_os_security_updates_before_app_installation():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "apk update && apk upgrade --no-cache" in dockerfile
    assert "busybox>=" not in dockerfile
    assert "sqlite-libs>=" not in dockerfile
    assert "python -m pip install --no-cache-dir --require-hashes -r requirements.lock" in dockerfile


def test_dockerfile_removes_build_only_pip_installer_after_locked_install():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    install = dockerfile.index("python -m pip install --no-cache-dir --require-hashes -r requirements.lock")
    removal = dockerfile.index("python -m pip uninstall -y pip")
    app_copy = dockerfile.index("COPY app ./app")
    assert install < removal < app_copy


def test_container_image_scan_retains_vulnerability_reports_and_sbom():
    workflow = (ROOT / ".github" / "workflows" / "container-image-scan.yml").read_text(encoding="utf-8")
    assert "format: json" in workflow
    assert "output: trivy-results.json" in workflow
    assert "anchore/sbom-action@66cbf4bc1f1c0d2edc94016e65bc221b6bb0ad6c" in workflow
    assert "format: cyclonedx-json" in workflow
    assert "scopeforge-container-sbom.cyclonedx.json" in workflow
    assert "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9" in workflow
    assert "retention-days: 30" in workflow
    assert "github.run_id" in workflow and "github.run_attempt" in workflow
    assert "if: always()" in workflow
    assert "security-events: write" in workflow


def test_container_smoke_workflow_checks_alpine_runtime_security_boundary():
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    assert "os.getuid() != 0" in workflow
    assert "os.getgid() != 0" in workflow
    assert "find_spec('pip') is None" in workflow
    assert 'scopeforge_uid="$(docker run --rm --entrypoint id scopeforge:ci -u scopeforge)"' in workflow
    assert 'scopeforge_gid="$(docker run --rm --entrypoint id scopeforge:ci -g scopeforge)"' in workflow
    assert "uid=${scopeforge_uid},gid=${scopeforge_gid}" in workflow
    assert "pathlib.Path('/app/data/.runtime-smoke')" in workflow
    assert "pathlib.Path('/tmp/.runtime-smoke')" in workflow
    assert "HostConfig.CapDrop" in workflow
    assert "no-new-privileges:true" in workflow


def test_multi_arch_container_workflow_builds_and_smoke_tests_amd64_and_arm64():
    workflow = (ROOT / ".github" / "workflows" / "container-multiarch.yml").read_text(encoding="utf-8")
    assert "platform: [linux/amd64, linux/arm64]" in workflow
    assert "docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a" in workflow
    assert "docker/setup-buildx-action@37fe631027851001ddb9b187196cc803df7f5f0e" in workflow
    assert "docker buildx build" in workflow
    assert "--platform" in workflow
    assert "--load" in workflow
    assert "--read-only" in workflow
    assert "--cap-drop ALL" in workflow
    assert "no-new-privileges:true" in workflow
    assert "find_spec('pip') is None" in workflow


def test_alpine_arm64_package_diagnostic_compares_pinned_python_bases():
    workflow = (ROOT / ".github" / "workflows" / "alpine-arm64-package-diagnostic.yml").read_text(encoding="utf-8")
    assert "workflow_dispatch:" in workflow
    assert "python:3.11-alpine3.25@sha256:" in workflow
    assert "arm64v8/python:3.11-alpine3.25@sha256:" in workflow
    assert "docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a" in workflow
    assert "docker pull --platform linux/arm64" in workflow
    assert "docker run --rm --platform linux/arm64 --entrypoint uname" in workflow
    assert 'test "$actual" = "aarch64"' in workflow
    assert "6613e2986ed2a8d79b8b17027fc27c4b7e0a1990a2f9c506a76bfc954f7839eb" in workflow
    assert "apk policy busybox busybox-binsh ssl_client sqlite-libs" in workflow
    assert "apk upgrade --no-cache" in workflow
    assert "apk list --installed busybox busybox-binsh ssl_client sqlite-libs" in workflow
    assert 'test "$actual" = "aarch64"' in workflow
    assert "trivy" not in workflow.lower()


def test_debian_trixie_evaluation_is_isolated_and_scans_both_architectures():
    workflow = (ROOT / ".github" / "workflows" / "debian-trixie-runtime-evaluation.yml").read_text(encoding="utf-8")
    assert "workflow_dispatch:" in workflow
    assert "arch: [amd64, arm64]" in workflow
    assert "python:3.11-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34" in workflow
    assert "docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a" in workflow
    assert "docker/setup-buildx-action@37fe631027851001ddb9b187196cc803df7f5f0e" in workflow
    assert "Dockerfile.debian-evaluation" in workflow
    assert "apt-get update && apt-get upgrade -y" in workflow
    assert "groupadd --system scopeforge" in workflow
    assert "apk " in workflow
    assert "docker buildx build" in workflow
    assert "--read-only" in workflow
    assert "--cap-drop ALL" in workflow
    assert "no-new-privileges:true" in workflow
    assert "find_spec('pip') is None" in workflow
    assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25" in workflow
    assert "version: v0.69.3" in workflow
    assert "format: json" in workflow
    assert "cyclonedx-json" in workflow


def test_amazonlinux_2023_evaluation_uses_python311_on_both_architectures_and_scans():
    workflow = (ROOT / ".github" / "workflows" / "amazonlinux-runtime-evaluation.yml").read_text(encoding="utf-8")
    assert "workflow_dispatch:" in workflow
    assert "arch: [amd64, arm64]" in workflow
    assert "public.ecr.aws/amazonlinux/amazonlinux:2023" in workflow
    assert "docker buildx imagetools inspect" in workflow
    assert "sha256:[0-9a-f]{64}" in workflow
    assert "BASE_IMAGE" in workflow
    assert "FROM ${BASE_IMAGE} AS dependency-builder" in workflow
    assert "FROM ${BASE_IMAGE} AS runtime" in workflow
    assert "dnf -y upgrade" in workflow
    assert "dnf -y install python3.11 python3.11-pip" in workflow
    assert "dnf -y install python3.11 shadow-utils" in workflow
    assert "python3.11 -m pip install --no-cache-dir --require-hashes --prefix=/install" in workflow
    assert "COPY --from=dependency-builder /install/ /usr/local/" in workflow
    assert "find_spec('pip') is None" in workflow
    assert "sys.version_info[:2] == (3, 11)" in workflow
    assert "--read-only" in workflow
    assert "--cap-drop ALL" in workflow
    assert "no-new-privileges:true" in workflow
    assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25" in workflow
    assert "version: v0.69.3" in workflow
    assert "format: json" in workflow
    assert "cyclonedx-json" in workflow
    assert "ignore-unfixed" in workflow
    assert "--exit-code 1" in workflow
