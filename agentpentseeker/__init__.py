"""AgentPentSeeker - a lean multi-agent pentest planner/runner CLI.

Agent roles: planner (structured plan + cost estimate), recon (safe
checks only), analyst (PA-001..PA-016 findings with evidence),
reporter (text / JSON / SARIF 2.1.0). Hard guardrails PA-101..PA-108
refuse out-of-scope, mass-scan, DoS, brute-force, phishing and
exploitation activity with no bypass flag.

AUTHORISED USE ONLY: only assess systems you own or have written
permission to test.
"""

__version__ = "1.0.0"

__all__ = ["__version__"]
