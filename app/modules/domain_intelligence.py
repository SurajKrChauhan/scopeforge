"""Passive DNS, reverse DNS, and TLS inspection helpers."""
from __future__ import annotations
import ipaddress, socket, ssl, re
from typing import Any
import dns.resolver

class InvalidTarget(ValueError):
    """Raised when a hostname or address is invalid or out of scope."""

def validate_hostname(value: str) -> str:
    host=value.strip().rstrip(".").lower()
    if not host or len(host)>253 or "://" in host or "/" in host or ":" in host:
        raise InvalidTarget("Enter a hostname only, such as example.com.")
    try: host.encode("idna")
    except UnicodeError as exc: raise InvalidTarget("The hostname is not valid.") from exc
    labels=host.split(".")
    if len(labels)<2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in labels):
        raise InvalidTarget("Enter a valid fully qualified domain name.")
    return host

def _resolve_public_host(host: str) -> None:
    try: results=socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)
    except socket.gaierror as exc: raise LookupError("The hostname could not be resolved.") from exc
    if not results: raise LookupError("The hostname has no address records.")
    for item in results:
        if not ipaddress.ip_address(item[4][0]).is_global:
            raise InvalidTarget("Targets resolving to private or non-global IP addresses are not allowed.")

def lookup_dns(hostname: str) -> dict[str, Any]:
    host=validate_hostname(hostname); resolver=dns.resolver.Resolver()
    resolver.timeout=2.0; resolver.lifetime=4.0; records={}
    for kind in ("A","AAAA","MX","NS","TXT","CAA"):
        try:
            answer=resolver.resolve(host,kind,raise_on_no_answer=False)
            records[kind]=[r.to_text() for r in answer] if answer.rrset else []
        except (dns.resolver.NXDOMAIN,dns.resolver.NoAnswer,dns.resolver.NoNameservers,dns.exception.Timeout):
            records[kind]=[]
    return {"hostname":host,"records":records,"note":"Public DNS data; results depend on resolver visibility."}

def reverse_dns(value: str) -> dict[str, Any]:
    try: address=ipaddress.ip_address(value.strip())
    except ValueError as exc: raise InvalidTarget("Enter a valid IPv4 or IPv6 address.") from exc
    if not address.is_global: raise InvalidTarget("Only globally routable public IP addresses are allowed.")
    try:
        name,aliases,_=socket.gethostbyaddr(str(address))
        return {"ip":str(address),"hostname":name,"aliases":aliases}
    except (socket.herror,socket.gaierror):
        return {"ip":str(address),"hostname":None,"aliases":[]}

def inspect_tls(hostname: str) -> dict[str, Any]:
    host=validate_hostname(hostname)
    _resolve_public_host(host)
    context=ssl.create_default_context()
    try:
        with socket.create_connection((host,443),timeout=4.0) as raw:
            with context.wrap_socket(raw,server_hostname=host) as conn:
                cert=conn.getpeercert()
                return {"hostname":host,"tls_version":conn.version(),"cipher":conn.cipher()[0] if conn.cipher() else None,
                    "subject":dict(x[0] for x in cert.get("subject",[])),"issuer":dict(x[0] for x in cert.get("issuer",[])),
                    "not_before":cert.get("notBefore"),"not_after":cert.get("notAfter"),
                    "san":[v for k,v in cert.get("subjectAltName",[]) if k=="DNS"][:30],"verified":True}
    except (OSError,ssl.SSLError) as exc:
        raise LookupError("TLS inspection failed or the certificate could not be verified.") from exc
