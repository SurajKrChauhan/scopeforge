"""Tests for metadata analysis helpers."""
import pytest

from app.modules.metadata_analysis import extract_website_metadata, inspect_uploaded_file


def test_extracts_title_description_and_canonical_url():
    html = """<html><head><title>  ScopeForge   Toolkit </title>
    <meta name="description" content="Ethical research tools">
    <meta property="og:title" content="ScopeForge">
    <link rel="canonical" href="/about"></head></html>"""
    result = extract_website_metadata(html, "https://example.com/page")
    assert result["title"] == "ScopeForge Toolkit"
    assert result["description"] == "Ethical research tools"
    assert result["canonical_url"] == "https://example.com/about"


def test_file_metadata_reports_hash_and_signature_without_saving():
    result = inspect_uploaded_file("sample.png", "image/png", b"\x89PNG\r\n\x1a\nabc")
    assert result["filename"] == "sample.png"
    assert result["detected_signature"] == "PNG image"
    assert len(result["sha256"]) == 64
    assert "not saved" in result["privacy"]


def test_rejects_empty_and_oversized_files():
    with pytest.raises(ValueError):
        inspect_uploaded_file("empty.txt", "text/plain", b"")
    with pytest.raises(ValueError):
        inspect_uploaded_file("large.bin", "application/octet-stream", b"x" * (5 * 1024 * 1024 + 1))
