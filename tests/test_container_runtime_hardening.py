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
