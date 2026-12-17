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
    assert "docker build --tag scopeforge:ci" in workflow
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
    assert "apt-get update && apt-get upgrade -y" in dockerfile
    assert "apt-get clean && rm -rf /var/lib/apt/lists/*" in dockerfile
    assert "python -m pip install --no-cache-dir --require-hashes -r requirements.lock" in dockerfile
