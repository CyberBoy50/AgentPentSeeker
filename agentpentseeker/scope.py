"""Scope handling: the written authorisation boundary for every run.

A scope file declares exactly which hosts and CIDRs may be assessed.
Two formats are supported:

* JSON: ``{"allowed_hosts": ["example.com", "*.lab.example.com",
  "10.0.0.5"], "allowed_cidrs": ["192.168.10.0/24"]}``
* Plain text: one host, wildcard, IP or CIDR per line; ``#`` starts
  a comment.

Hard limits (PA-103): a single CIDR may cover at most 256 addresses
(a /24), and at most 8 CIDRs may be declared. There is no way to
raise these limits from the command line.
"""

from __future__ import annotations

import ipaddress
import json
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

MAX_CIDR_ADDRESSES = 256
MAX_CIDRS = 8
MAX_TARGETS_PER_RUN = 64


class Refusal(Exception):
    """A guardrail refusal. Carries the rule id and the evidence."""

    def __init__(self, rule_id: str, message: str, evidence: str = "") -> None:
        super().__init__(f"[{rule_id}] {message}")
        self.rule_id = rule_id
        self.message = message
        self.evidence = evidence


@dataclass(frozen=True)
class Target:
    raw: str
    url: str
    scheme: str
    host: str
    port: int

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False


def parse_target(raw: str) -> Target:
    text = raw.strip()
    if not text:
        raise ValueError("empty target")
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme in target: {raw!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"no host in target: {raw!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    url = f"{parsed.scheme}://{host}"
    default_port = 443 if parsed.scheme == "https" else 80
    if port != default_port:
        url += f":{port}"
    url += path
    if parsed.query:
        url += "?" + parsed.query
    return Target(raw=raw, url=url, scheme=parsed.scheme, host=host, port=port)


def _resolve_host(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return []
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


@dataclass
class Scope:
    hosts: set[str] = field(default_factory=set)
    wildcards: list[str] = field(default_factory=list)  # suffixes like ".lab.example.com"
    cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    source: str = ""

    def _add_entry(self, entry: str) -> None:
        text = entry.strip().lower()
        if not text:
            return
        if "/" in text:
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                raise Refusal("PA-103", f"invalid CIDR in scope: {entry!r}", evidence=entry)
            if network.num_addresses > MAX_CIDR_ADDRESSES:
                raise Refusal(
                    "PA-103",
                    f"scope CIDR {text} covers {network.num_addresses} addresses; "
                    f"the hard cap is {MAX_CIDR_ADDRESSES} (a /24)",
                    evidence=text,
                )
            self.cidrs.append(network)
            if len(self.cidrs) > MAX_CIDRS:
                raise Refusal(
                    "PA-103",
                    f"scope declares more than {MAX_CIDRS} CIDRs",
                    evidence=text,
                )
            return
        if text.startswith("*."):
            self.wildcards.append(text[1:])  # ".example.com"
            return
        self.hosts.add(text)

    def allows_host(self, host: str, resolve: bool = False, resolver=None) -> bool:
        host = host.strip().lower()
        if not host:
            return False
        if host in self.hosts:
            return True
        for suffix in self.wildcards:
            if host.endswith(suffix) and host != suffix[1:]:
                return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            return any(ip in network for network in self.cidrs)
        if resolve and self.cidrs:
            resolve_fn = resolver or _resolve_host
            for resolved in resolve_fn(host):
                try:
                    resolved_ip = ipaddress.ip_address(resolved)
                except ValueError:
                    continue
                if any(resolved_ip in network for network in self.cidrs):
                    return True
        return False

    def allows_target(self, target: Target, resolve: bool = False, resolver=None) -> bool:
        return self.allows_host(target.host, resolve=resolve, resolver=resolver)

    def summary(self) -> dict:
        return {
            "source": self.source,
            "hosts": sorted(self.hosts),
            "wildcards": sorted("*" + w for w in self.wildcards),
            "cidrs": [str(c) for c in self.cidrs],
        }


def load_scope(path: str | Path) -> Scope:
    scope_path = Path(path)
    if not scope_path.is_file():
        raise Refusal("PA-101", f"scope file not found: {scope_path}", evidence=str(scope_path))
    text = scope_path.read_text(encoding="utf-8")
    scope = Scope(source=str(scope_path))
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise Refusal("PA-101", f"scope file is not valid JSON: {exc}", evidence=str(scope_path))
        entries: list[str] = []
        for key in ("allowed_hosts", "hosts"):
            value = data.get(key, [])
            if isinstance(value, list):
                entries.extend(str(v) for v in value)
        for key in ("allowed_cidrs", "cidrs"):
            value = data.get(key, [])
            if isinstance(value, list):
                entries.extend(str(v) for v in value)
        for entry in entries:
            scope._add_entry(entry)
    else:
        for line in text.splitlines():
            entry = line.split("#", 1)[0].strip()
            if entry:
                scope._add_entry(entry)
    if not scope.hosts and not scope.wildcards and not scope.cidrs:
        raise Refusal("PA-101", "scope file declares no hosts or CIDRs", evidence=str(scope_path))
    return scope
