"""Website and uploaded-file metadata inspection."""
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import PurePath
from urllib.parse import urljoin, urlparse


class _MetadataParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts = []
        self.in_title = False
        self.meta = {}
        self.canonical = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag.lower() == "title":
            self.in_title = True
        elif tag.lower() == "meta":
            key = (attrs.get("name") or attrs.get("property") or "").strip().lower()
            value = (attrs.get("content") or "").strip()
            if key and value and key not in self.meta:
                self.meta[key] = value
        elif tag.lower() == "link":
            rel = (attrs.get("rel") or "").lower().split()
            if "canonical" in rel and attrs.get("href"):
                self.canonical = attrs["href"]

    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)


def extract_website_metadata(html: str, page_url: str) -> dict:
    """Extract common descriptive metadata without executing page scripts."""
    parser = _MetadataParser()
    parser.feed(html[:1_000_000])
    parsed = urlparse(page_url)
    canonical = urljoin(page_url, parser.canonical) if parser.canonical else None
    return {
        "url": page_url,
        "host": parsed.hostname,
        "title": " ".join(" ".join(parser.title_parts).split()) or None,
        "description": parser.meta.get("description") or parser.meta.get("og:description"),
        "author": parser.meta.get("author"),
        "published_time": parser.meta.get("article:published_time"),
        "og_title": parser.meta.get("og:title"),
        "og_type": parser.meta.get("og:type"),
        "canonical_url": canonical,
        "note": "Metadata is publisher-controlled and should not be treated as verified facts.",
    }


def inspect_uploaded_file(filename: str, content_type: str | None, data: bytes) -> dict:
    """Report basic metadata for a bounded in-memory upload; never persist its contents."""
    if not data:
        raise ValueError("The uploaded file is empty.")
    if len(data) > 5 * 1024 * 1024:
        raise ValueError("Files must be 5 MB or smaller.")

    safe_name = PurePath((filename or "uploaded-file").replace("\\", "/")).name
    signature = "unknown"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        signature = "PNG image"
    elif data.startswith(b"\xff\xd8\xff"):
        signature = "JPEG image"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        signature = "GIF image"
    elif data.startswith(b"%PDF-"):
        signature = "PDF document"
    elif data.startswith(b"PK\x03\x04"):
        signature = "ZIP-based file"
    elif data.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00")):
        signature = "Windows icon/cursor"

    return {
        "filename": safe_name,
        "extension": PurePath(safe_name).suffix.lower() or None,
        "declared_content_type": content_type,
        "size_bytes": len(data),
        "sha256": sha256(data).hexdigest(),
        "detected_signature": signature,
        "metadata_scope": "Basic file properties only; embedded EXIF/document metadata is not extracted.",
        "privacy": "Processed in memory and not saved by ScopeForge.",
    }
