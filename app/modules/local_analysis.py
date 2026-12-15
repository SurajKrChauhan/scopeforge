"""Offline analysis helpers."""
from __future__ import annotations
from email import policy
from email.parser import Parser
import math, re
from typing import Any

def analyze_password(password: str) -> dict[str, Any]:
    if len(password)>1024: raise ValueError("Password input must be 1024 characters or fewer.")
    if not password: return {"length":0,"score":0,"strength":"empty","suggestions":["Enter a password to analyze."]}
    pools=[bool(re.search(p,password)) for p in (r"[a-z]",r"[A-Z]",r"[0-9]",r"[^A-Za-z0-9]")]
    alphabet=(26 if pools[0] else 0)+(26 if pools[1] else 0)+(10 if pools[2] else 0)+(32 if pools[3] else 0)
    entropy=len(password)*math.log2(max(alphabet,1)); score=min(4,max(0,int(entropy//25)))
    if len(password)<12: score=min(score,2)
    if len(set(password))<=3: score=min(score,1)
    labels=["very weak","weak","fair","strong","very strong"]; tips=[]
    if len(password)<12: tips.append("Use at least 12 characters.")
    if sum(pools)<3: tips.append("Mix uppercase, lowercase, numbers, and symbols.")
    if len(set(password))<=3: tips.append("Avoid repeating the same few characters.")
    if not tips: tips.append("Good length and character variety; avoid reusing passwords.")
    return {"length":len(password),"score":score,"strength":labels[score],"estimated_entropy_bits":round(entropy,1),
        "suggestions":tips,"privacy":"Local heuristic only. Do not submit passwords you actively use."}

def parse_email_headers(raw_headers: str) -> dict[str, Any]:
    if len(raw_headers)>50000: raise ValueError("Header input must be 50 KB or smaller.")
    message=Parser(policy=policy.default).parsestr(raw_headers,headersonly=True)
    names=("From","To","Date","Subject","Message-ID","Reply-To")
    summary={n.lower().replace("-","_"):str(message.get(n,""))[:500] for n in names if message.get(n)}
    received=[str(x)[:1000] for x in message.get_all("Received",[])[:20]]
    auth=[str(x)[:2000] for x in message.get_all("Authentication-Results",[])[:10]]
    return {"headers":summary,"received_hops":received,"authentication_results":auth,"received_count":len(received),
        "note":"Informational only. Received lines can be forged; verify authentication results with the sending provider."}
