"""Optional local Ollama narration for assessment summaries.

Narration is strictly optional: the tool works fully without it.
When enabled, only the findings summary (rule ids, severities,
evidence strings) is sent to the configured Ollama endpoint, which
defaults to http://localhost:11434. Any failure - connection
refused, timeout, malformed reply - falls back to a deterministic
template summary. No data leaves the machine unless the operator
explicitly points --ollama-url elsewhere.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "llama3.1"


def template_summary(summary: dict) -> str:
    counts = summary.get("severity_counts", {})
    total = summary.get("total_findings", 0)
    targets = summary.get("targets", [])
    parts = [
        f"Assessment of {len(targets)} target(s) produced {total} finding(s)."
    ]
    if total:
        breakdown = ", ".join(
            f"{counts.get(level, 0)} {level}"
            for level in ("critical", "high", "medium", "low", "info")
            if counts.get(level, 0)
        )
        parts.append(f"Severity breakdown: {breakdown}.")
        top = summary.get("top_findings", [])
        if top:
            parts.append("Highest-priority items:")
            for item in top[:5]:
                parts.append(
                    f"- [{item['rule_id']}] {item['title']} on {item['target']} "
                    f"({item['severity']}): {item['evidence']}"
                )
    else:
        parts.append(
            "No issues were detected by the safe checks that ran. "
            "This is not a guarantee of security: the checks are "
            "observational and cover headers, cookies, TLS, well-known "
            "paths and banners only."
        )
    parts.append(
        "Remediation guidance for each finding is included in the full report."
    )
    return "\n".join(parts)


class OllamaNarrator:
    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_URL,
        model: str = DEFAULT_OLLAMA_MODEL,
        *,
        timeout: float = 15.0,
        opener=None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    def narrate(self, summary: dict) -> tuple[str, bool]:
        """Return (text, used_llm). Falls back to the template."""
        fallback = template_summary(summary)
        prompt = (
            "You are summarising an authorised security assessment for the "
            "system owner. Write a short, plain-language summary (under 200 "
            "words) of the findings below: what matters most, and what to "
            "fix first. Do not invent findings that are not listed.\n\n"
            + fallback
        )
        payload = json.dumps(
            {"model": self.model, "prompt": prompt, "stream": False}
        ).encode("utf-8")
        request = urllib.request.Request(
            self.base_url + "/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener(request, timeout=self.timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            text = str(data.get("response", "")).strip()
            if text:
                return text, True
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            pass
        return fallback, False
