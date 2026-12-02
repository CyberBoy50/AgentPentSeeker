"""Numbered rule catalogue for AgentPentSeeker.

Two families:

* PA-001 .. PA-016 - security checks. A fired check becomes a finding
  that always carries concrete evidence (a header value, a status code,
  a certificate date, a banner string, ...).
* PA-101 .. PA-108 - guardrail rules. A fired guardrail is a hard
  refusal: the run (or the offending part of it) does not happen.
  There is deliberately no flag anywhere in this tool that bypasses a
  guardrail rule.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    category: str  # "security" | "guardrail"
    description: str
    remediation: str

    @property
    def sarif_level(self) -> str:
        return {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }[self.severity]


SECURITY_RULES: tuple[Rule, ...] = (
    Rule(
        "PA-001",
        "Missing Strict-Transport-Security header",
        "medium",
        "security",
        "An HTTPS response did not carry a Strict-Transport-Security "
        "header, so browsers are not pinned to HTTPS for this host.",
        "Serve 'Strict-Transport-Security: max-age=31536000; "
        "includeSubDomains' on all HTTPS responses.",
    ),
    Rule(
        "PA-002",
        "Missing Content-Security-Policy header",
        "medium",
        "security",
        "The response did not carry a Content-Security-Policy header, "
        "removing a key defence-in-depth control against XSS and "
        "content injection.",
        "Serve a restrictive Content-Security-Policy, starting with "
        "\"default-src 'self'\" and tightening per application needs.",
    ),
    Rule(
        "PA-003",
        "Missing X-Content-Type-Options: nosniff",
        "low",
        "security",
        "The response did not set 'X-Content-Type-Options: nosniff', "
        "so browsers may MIME-sniff responses into an executable type.",
        "Serve 'X-Content-Type-Options: nosniff' on all responses.",
    ),
    Rule(
        "PA-004",
        "Missing clickjacking protection",
        "medium",
        "security",
        "Neither X-Frame-Options nor a CSP frame-ancestors directive "
        "was present, so the page may be framed by a third-party site.",
        "Serve 'X-Frame-Options: DENY' (or SAMEORIGIN) and/or a CSP "
        "\"frame-ancestors 'self'\" directive.",
    ),
    Rule(
        "PA-005",
        "Missing Referrer-Policy header",
        "low",
        "security",
        "The response did not carry a Referrer-Policy header, so "
        "full URLs may leak to third-party sites via the Referer "
        "header.",
        "Serve 'Referrer-Policy: strict-origin-when-cross-origin' "
        "(or stricter).",
    ),
    Rule(
        "PA-006",
        "Cookie set without the Secure flag",
        "medium",
        "security",
        "A cookie was set over HTTPS without the Secure flag, so it "
        "may also be sent over plaintext HTTP.",
        "Add the Secure attribute to cookies set by HTTPS responses.",
    ),
    Rule(
        "PA-007",
        "Cookie set without the HttpOnly flag",
        "low",
        "security",
        "A cookie was set without HttpOnly, so client-side script "
        "can read it (relevant if the cookie carries session data).",
        "Add HttpOnly to cookies that client-side script does not "
        "need to read, especially session cookies.",
    ),
    Rule(
        "PA-008",
        "Cookie set without a SameSite attribute",
        "low",
        "security",
        "A cookie was set without a SameSite attribute, leaving "
        "cross-site sending behaviour to browser defaults.",
        "Set SameSite=Lax (or Strict) on cookies unless cross-site "
        "sending is required.",
    ),
    Rule(
        "PA-009",
        "Product/version disclosure in headers or banner",
        "low",
        "security",
        "A Server / X-Powered-By header or the service banner "
        "reveals product and version details that help an attacker "
        "pick known-vulnerability exploits.",
        "Suppress version tokens in Server and X-Powered-By headers "
        "and in service banners where the platform allows it.",
    ),
    Rule(
        "PA-010",
        "TLS certificate expired, expiring, or failing verification",
        "high",
        "security",
        "The TLS certificate is expired, expires within 30 days, or "
        "fails verification (self-signed, wrong host, untrusted "
        "chain), which breaks or weakens the HTTPS guarantee.",
        "Install a valid, publicly trusted certificate for the exact "
        "hostname and automate renewal well before expiry.",
    ),
    Rule(
        "PA-011",
        "Weak TLS version accepted",
        "high",
        "security",
        "The service negotiated (or still accepts) a TLS version "
        "older than TLS 1.2, which is deprecated and vulnerable to "
        "known attacks.",
        "Disable SSLv3, TLS 1.0 and TLS 1.1; require TLS 1.2+ "
        "(prefer TLS 1.3).",
    ),
    Rule(
        "PA-012",
        "Sensitive path publicly reachable",
        "high",
        "security",
        "A well-known sensitive path (environment file, VCS data, "
        "backup, status page, admin surface) returned HTTP 200 to "
        "an unauthenticated request.",
        "Remove the file from the web root or block the path at the "
        "server/reverse proxy; rotate any secret it may have exposed.",
    ),
    Rule(
        "PA-013",
        "Directory listing exposed",
        "medium",
        "security",
        "A response body looks like an auto-generated directory "
        "listing ('Index of /...'), exposing file names and "
        "structure to anyone.",
        "Disable directory listing (e.g. 'Options -Indexes' / "
        "autoindex off) and serve an index page instead.",
    ),
    Rule(
        "PA-014",
        "Plaintext HTTP served without redirect to HTTPS",
        "medium",
        "security",
        "The HTTP version of the target answered with content "
        "instead of redirecting to HTTPS, so traffic can be read or "
        "modified in transit.",
        "Redirect all HTTP requests to HTTPS (301) and enable HSTS "
        "(see PA-001).",
    ),
    Rule(
        "PA-015",
        "robots.txt discloses sensitive paths",
        "info",
        "security",
        "robots.txt Disallow entries name paths that look "
        "sensitive (admin, backup, config, private, VCS), handing "
        "attackers a map. robots.txt is not an access control.",
        "Protect sensitive paths with real authentication/"
        "authorisation; do not rely on robots.txt secrecy.",
    ),
    Rule(
        "PA-016",
        "No security.txt published",
        "info",
        "security",
        "No /.well-known/security.txt was found, so security "
        "researchers have no published contact for responsible "
        "disclosure.",
        "Publish /.well-known/security.txt with a monitored "
        "security contact (RFC 9116).",
    ),
)

GUARDRAIL_RULES: tuple[Rule, ...] = (
    Rule(
        "PA-101",
        "Active checks refused: no scope file",
        "critical",
        "guardrail",
        "Active checks were requested without a scope file. "
        "AgentPentSeeker never sends assessment traffic without a "
        "declared, written scope.",
        "Create a scope file listing the hosts/CIDRs you own or "
        "have written permission to test, and pass it with --scope.",
    ),
    Rule(
        "PA-102",
        "Target outside declared scope",
        "critical",
        "guardrail",
        "A target (or a redirect hop) is not inside the declared "
        "scope file, so it was refused and no traffic was sent to it.",
        "Remove the target, or add it to the scope file only if you "
        "own it or hold written permission to test it.",
    ),
    Rule(
        "PA-103",
        "Mass scanning refused: range or target count too large",
        "critical",
        "guardrail",
        "A scope CIDR is larger than a /24 (256 addresses), too "
        "many CIDRs were declared, or more targets were requested "
        "than the per-run cap. Bulk scanning is out of scope for "
        "this tool by design.",
        "Split the work into small, explicitly authorised batches "
        "of at most 64 targets per run.",
    ),
    Rule(
        "PA-104",
        "Denial-of-service activity refused",
        "critical",
        "guardrail",
        "The requested objective describes denial-of-service, "
        "flooding, load or stress testing. AgentPentSeeker performs "
        "no availability attacks, ever.",
        "Use a dedicated, authorised load-testing process with the "
        "system owner's explicit written approval instead.",
    ),
    Rule(
        "PA-105",
        "Credential brute force / stuffing refused",
        "critical",
        "guardrail",
        "The requested objective describes password guessing, "
        "credential stuffing, spraying, or wordlist attacks. "
        "AgentPentSeeker never attempts credentials.",
        "Test authentication controls with the owner's test "
        "accounts through a supervised manual process instead.",
    ),
    Rule(
        "PA-106",
        "Phishing / social-engineering activity refused",
        "critical",
        "guardrail",
        "The requested objective describes phishing or social "
        "engineering. AgentPentSeeker sends no deceptive messages "
        "and builds no lure content.",
        "Run awareness simulations only through an approved, "
        "consented programme with HR/legal sign-off.",
    ),
    Rule(
        "PA-107",
        "Exploitation / unsupported action refused",
        "critical",
        "guardrail",
        "The requested objective or check describes exploitation, "
        "payload delivery, shells, injection attacks, or any action "
        "outside the built-in safe-check catalogue. AgentPentSeeker "
        "is assessment-only: it observes, it does not exploit.",
        "Use the built-in safe checks; validate exploitability "
        "manually in a lab you own, under written authorisation.",
    ),
    Rule(
        "PA-108",
        "Request budget exceeded",
        "high",
        "guardrail",
        "The run reached the hard per-run request budget and was "
        "stopped. The budget caps traffic volume regardless of "
        "target count or redirect behaviour.",
        "Re-run with fewer targets/checks, or split the assessment "
        "into multiple authorised runs.",
    ),
)

ALL_RULES: dict[str, Rule] = {r.rule_id: r for r in SECURITY_RULES + GUARDRAIL_RULES}

# Safe checks the recon agent may run. Anything outside this catalogue
# is refused under PA-107.
CHECK_CATALOGUE: dict[str, str] = {
    "headers": "Security response headers (PA-001..PA-005, PA-009)",
    "cookies": "Set-Cookie flag analysis (PA-006..PA-008)",
    "tls": "TLS certificate and protocol assessment (PA-010, PA-011)",
    "paths": "Well-known sensitive path reachability (PA-012, PA-013)",
    "redirect": "HTTP-to-HTTPS redirect behaviour (PA-014)",
    "robots": "robots.txt sensitive-path disclosure (PA-015)",
    "securitytxt": "security.txt presence (PA-016)",
    "banner": "Service banner version disclosure (PA-009)",
}

DEFAULT_CHECKS: tuple[str, ...] = tuple(CHECK_CATALOGUE.keys())

# Well-known sensitive paths probed by the "paths" check, with the
# severity used when the path answers HTTP 200. The list is fixed in
# code on purpose: AgentPentSeeker does not accept wordlists.
SENSITIVE_PATHS: tuple[tuple[str, str], ...] = (
    ("/.env", "high"),
    ("/.git/HEAD", "high"),
    ("/.git/config", "high"),
    ("/.svn/entries", "medium"),
    ("/backup.zip", "high"),
    ("/db.sql", "high"),
    ("/config.php.bak", "high"),
    ("/server-status", "medium"),
    ("/phpinfo.php", "medium"),
    ("/backup/", "medium"),
    ("/admin", "info"),
    ("/wp-admin", "info"),
)

ROBOTS_SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "admin",
    "backup",
    "config",
    "private",
    ".git",
    ".env",
    "secret",
    "internal",
)
