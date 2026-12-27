# Design Documents Sitemap

Living index of checked-in technical specifications for `coldpin` (Coldpin; EGM living-documentation standard).

| Document | Status | Author | Last Updated | Scope |
|---|---|---|---|---|
| [coldpin.md](coldpin.md) | Approved | hynko431 | 2026-11-21 | Foundational zero-dep Node 24+ CLI & core architecture: in-memory quarantine, lexical taint scoping & non-regex obfuscation calibration, provenance-aware 3-tier parity, and Split-Plane SQLite DDL. |
| [coldpin-v1.7-mcp-contract.md](coldpin-v1.7-mcp-contract.md) | Implemented (Release A) | hynko431 | 2026-12-27 | Release A (`v1.7.0`) deterministic MCP contract revision (`initialize.instructions`, `<= 2,100`-token sibling-routed catalog, wire-verified `SS-11`, unified session index + `get_artifact_report(section:"index")`, single-epoch fail-closed `roots/list_changed`, shared-core HTTP pool & `503`/auth hardening, `.npmrc`-only + tighten-only `verify_confusion`, uniform decision envelopes, drift cleanup) and Release B isolated 6-scenario paired Eval Tier-3 harness (`docs/verification/tier3-uplift.json`, behavioral-digest freshness). |

## Related Verification & Governance Records

- [Fact Ledger](../fact-ledger.md) — Verified P/S+/S/K citations for all regulatory dates, ATT&CK/ATLAS/OWASP MCP IDs, and standards.
- [Testing & Verification](../../TESTING.md) — Test layers, mutation checks, and verification boundaries.
- [Benchmarks](../../skills/coldpin/BENCHMARK.md) — Executed Tier 1–2 measurements and Tier 3 live-eval readiness.
- [SkillSpector Self-Audit](../verification/skill-inspector-self-audit.md) — Deterministic security self-audit of the `coldpin` skill, MCP manifests, and compiled runtime parity.
