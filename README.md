# AgentPentSeeker 🛡️

**A lean multi-agent pentest planner/runner CLI for AUTHORISED targets only — planner, recon, analyst and reporter agents run safe checks, map them to 24 numbered rules with evidence, and remember every run.**

> **AUTHORISED USE ONLY — only test systems you own or have written permission to test.** AgentPentSeeker refuses to send any traffic without a scope file declaring exactly that permission. See the [Authorised use](#authorised-use-only) section before running anything.

## What it does

AgentPentSeeker is a small, dependency-free Python CLI edition of the autonomous multi-agent pentest platform concept. Four agent roles cooperate on every assessment:

- **Planner agent** — validates the guardrails, builds a structured assessment plan (steps per agent, per target), and prints a **pre-run cost estimate**: estimated requests, wall-clock seconds, and LLM token cost (local Ollama = $0; cloud pricing via `--llm-price-per-1k`).
- **Recon agent** — runs **safe checks only** against in-scope targets: security response headers, cookie flags, TLS certificate/protocol assessment, well-known sensitive-path reachability, HTTP→HTTPS redirect behaviour, robots.txt disclosure, security.txt presence, and a single-port service banner grab. No payloads, no credential attempts, no port scanning, no wordlists.
- **Analyst agent** — maps observations to **16 numbered security rules (PA-001 … PA-016)**. Every finding carries concrete evidence (the missing header, the cookie string, the certificate expiry date, the banner text) plus remediation guidance.
- **Reporter agent** — writes **text, JSON, or SARIF 2.1.0** reports, persists the run to **SQLite memory** (runs, findings, known targets — refused runs are recorded too), and can narrate the summary via a **local Ollama** model with automatic template fallback. The tool works fully without Ollama.

### The 24 numbered rules

**Security checks (PA-001 … PA-016):** missing HSTS · missing CSP · missing `X-Content-Type-Options: nosniff` · missing clickjacking protection · missing Referrer-Policy · cookie without Secure · cookie without HttpOnly · cookie without SameSite · product/version disclosure (headers/banner) · TLS certificate expired/expiring/unverifiable · weak TLS version · sensitive path publicly reachable (`.env`, `.git/HEAD`, backups, status pages…) · directory listing exposed · plaintext HTTP without HTTPS redirect · robots.txt disclosing sensitive paths · no security.txt published.

**Guardrail rules (PA-101 … PA-108) — hard refusals, no bypass flag exists:** no scope file → no active checks · target or redirect hop outside scope · mass scanning (CIDR larger than /24, or more than 64 targets/run) · denial-of-service objectives · credential brute-force/stuffing objectives · phishing/social-engineering objectives · exploitation or any action outside the safe-check catalogue · per-run request budget exceeded (hard cap 500, minimum 0.2s between requests).

Run `python3 -m agentpentseeker rules` for the full catalogue.

## Original

AgentPentSeeker is **100% original code**, written from scratch in Python (standard library only). It is an upgrade of [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) — **35,367 stars, MIT** — an autonomous multi-agent pentest platform written in Go + TypeScript. AgentPentSeeker re-implements the multi-agent assessment concept as a lean, auditable CLI: the same planner → recon → analyst → reporter shape, but with hard scope guardrails, a safe-checks-only catalogue, SQLite run memory, SARIF export and a pre-run cost estimator, and no infrastructure to deploy. No code was copied from the original.

## Install

Python 3.10+ — standard library only, no dependencies, no pip installs.

```bash
git clone https://github.com/CyberBoy50/AgentPentSeeker.git
cd AgentPentSeeker
python3 -m agentpentseeker --help
# or
python3 run.py --help
```

## Authorised use only

**Only test systems you own or have written permission to test.** This is not a formality — it is enforced in code:

- `run` requires `--scope <file>`. Without a scope file, active checks are refused (PA-101) and zero traffic is sent.
- Every target — and every redirect hop — must be inside the scope. Anything outside is refused (PA-102) before a request is made.
- Scope CIDRs are capped at a /24 (256 addresses) and runs at 64 targets (PA-103). Bulk scanning is refused by design.
- Objectives describing DoS (PA-104), credential brute force/stuffing (PA-105), phishing (PA-106), or exploitation (PA-107) are refused. Checks outside the built-in safe catalogue are refused.
- Every run is bounded by a hard request budget (PA-108) and paced with a minimum delay between requests.
- There is **no `--force`, `--bypass` or equivalent flag**. A test asserts this.

Unauthorized testing of systems you do not own may be illegal. Get written permission first, keep it with your scope file, and stay inside it.

## Usage

### 1. Write a scope file

JSON (`examples/scope.example.json`):

```json
{
  "allowed_hosts": ["127.0.0.1", "localhost", "app.lab.example.com", "*.staging.example.com"],
  "allowed_cidrs": ["192.168.10.0/24"]
}
```

Plain text also works — one host, `*.wildcard`, IP or CIDR per line, `#` for comments. Hostnames that resolve into a declared CIDR are in scope; explicitly listed hosts always are.

### 2. Plan (no traffic)

```bash
python3 -m agentpentseeker plan \
  --target https://app.lab.example.com \
  --scope scope.json \
  --objective "headers, cookies and TLS review"
```

Prints the agent steps and the pre-run cost estimate (requests, seconds, LLM tokens/cost). `plan` works without a scope, but marks active checks as blocked until one is supplied.

### 3. Run safe checks

```bash
python3 -m agentpentseeker run \
  --target https://app.lab.example.com \
  --scope scope.json \
  --objective "headers, cookies and TLS review" \
  --format sarif --out report.sarif
```

Shows the cost estimate, asks for confirmation (`--yes` to skip), then runs. Options: `--checks headers,tls,paths` (subset of the safe catalogue), `--format text|json|sarif`, `--out <file>`, `--db <path>` (default `~/.agentpentseeker/memory.db`), `--max-requests N` (clamped to the hard cap of 500), `--timeout`, `--delay` (0.2s floor), `--narrate` with `--ollama-url` / `--ollama-model`.

Exit codes: `0` success · `2` usage/input error · `3` guardrail refusal · `4` completed with target errors or budget stop (partial results kept).

### 4. Memory: history and re-export

```bash
python3 -m agentpentseeker history --limit 10
python3 -m agentpentseeker export --run-id 3 --format sarif --out run3.sarif
```

### Optional Ollama narration

With `--narrate`, the reporter sends the findings summary (rule ids, severities, evidence — never raw response bodies) to a local Ollama at `http://localhost:11434` and includes its plain-language summary. If Ollama is unreachable or returns nothing usable, the report falls back to a built-in template summary. Nothing leaves your machine unless you point `--ollama-url` somewhere else.

## Known limits

Honest limits of this lean edition:

- **Observational, not exploitative.** Safe checks observe headers, cookies, TLS, well-known paths and banners. A clean report means "nothing detected by these checks", never "secure". There is no authentication testing, no injection testing, no JavaScript rendering, and no crawling beyond the target URL and the fixed path list.
- **Header checks are presence/value based** on the base response (after in-scope redirects). They do not evaluate CSP quality beyond `frame-ancestors`, and cookie checks flag every cookie, including harmless preference cookies.
- **Fixed path list by design.** The 12 probed paths are hard-coded; there is no wordlist support (that would be directory brute-forcing, refused under PA-105/PA-103 thinking). Custom application paths are not discovered.
- **TLS legacy probe can be inconclusive.** PA-011 relies on the negotiated version plus a TLS ≤1.1 handshake attempt; modern OpenSSL builds may refuse the client-side attempt, in which case only the negotiated version is judged. Certificate dates are read from an unverified handshake so expiry can be reported even for self-signed certs; verification failure itself is reported under PA-010.
- **Objective screening is keyword-based and blunt.** It refuses objectives containing forbidden phrases even in innocent phrasing ("confirm no sql injection surface" will be refused). Rephrase in terms of the safe checks instead. It is a guardrail, not a semantic judge — the real protection is that the check catalogue contains only safe checks.
- **Scope matching is host-based.** Ports are not scope-checked (any port on an in-scope host may be assessed via its URL; the banner grab touches only the target's own port). DNS is resolved at validation time; a hostname whose DNS changes mid-run (rebinding) is not re-validated per request, though redirect hops are host-checked.
- **Banner grab is single-shot.** It reads up to 1 KB from the target port without sending a probe; HTTP ports usually stay silent, so PA-009 banner evidence mostly comes from non-HTTP services.
- **Narration quality depends on your local model.** The template fallback is deterministic; Ollama output is not verified against the findings beyond the prompt instruction.
- **SARIF locations are URLs**, not source files — SARIF consumers that expect file artifacts will still parse the report, but code-scanning UIs may display locations differently.

## Tests

77 unit tests (unittest, standard library). Tests never contact real external targets: they use an in-memory fake transport and a localhost `http.server` fixture.

```bash
python3 -m unittest discover -s tests -v
# Ran 77 tests in ~4s
# OK
```

Coverage includes: scope parsing and membership (exact, wildcard, CIDR, DNS-resolved), oversized-CIDR refusal, every guardrail refusal (PA-101 … PA-108), the absence of bypass flags, planner cost-estimate maths, analyst findings for insecure and clean targets (all 16 security rules), budget-stop partial results, SQLite memory round-trips, JSON/SARIF structure, Ollama fallback, and end-to-end CLI runs against the localhost fixture (including out-of-scope redirect blocking).

## License

MIT — Copyright (c) 2026 CyberBoy50. See [LICENSE](LICENSE).
