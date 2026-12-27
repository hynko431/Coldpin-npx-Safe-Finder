# 7 MCP Tools, Resources & Prompts

> **Coldpin v1.7.0** · Section: MCP & CLI · Available on: Local stdio (lib/mcp.mjs), Self-Hosted HTTP (lib/mcp-http.mjs), Official MCP Registry
> Canonical HTML: https://coldpin-docs.pages.dev/docs/mcp-tools/

Coldpin exposes a static, plain-English MCP catalog (`MCP 2025-11-25`, `2025-06-18`, `2025-03-26`) with a SHA-256-pinned `initialize.instructions` string (822 chars ASCII), pinned in `catalog/mcp-schema-pin.json` at `1,906 <= 2,100` estimated tokens (`7,623 chars`). Recover active report IDs after context compaction via `coldpin://session/report-index` or `get_artifact_report(section: "index")`. Control-plane parameters (`policy_path`, writable `audit_log_path`, `override_ticket_id`) are permanently omitted from tool schemas; `verify_confusion.private_scopes` is additive only.

## 7 Read-Only MCP Tools

| Tool Name | Description | Parameters (* = required) | Posture |
| --- | --- | --- | --- |
| `discover_packages` | Search npm metadata for candidates with name-lookalike, release-age, policy, and advisory previews. Read-only; use inspect_package_artifact to scan one package or audit_manifest_batch for package.json. | `query*, org, creator, category, limit, detail` | Read-only |
| `inspect_package_artifact` | Unpack one npm package or local .tgz in memory without running scripts to check hooks, exfiltration, source parity, provenance, and advisories. Use discover_packages to search or resolve_safe_anchor for Git rollback. | `package_spec, tarball_path, git_dir, subdir, offline, detail, format` | Read-only · MCP App Card |
| `resolve_safe_anchor` | Walk Git history to find the first malicious commit and a clean pre-compromise release or alternative. Use inspect_package_artifact for one version or audit_verify for audit.jsonl logs. | `package_name*, git_dir, repo_url, subdir, window, detail` | Read-only · MCP App Card |
| `verify_confusion` | Check a root-confined package.json and .npmrc for unpinned private scopes (T1195.001). Fails closed with isError:false if unconfigured or unpinned. Use audit_manifest_batch for vulnerability screening. | `manifest_path, private_scopes, check_public` | Read-only · MCP App Card |
| `audit_verify` | Verify a root-confined Coldpin audit.jsonl SHA-256 hash chain for gaps or tampering. Tampered chains return valid:false with isError:false. Use verify_confusion or audit_manifest_batch for package.json. | `audit_log_path*` | Read-only |
| `audit_manifest_batch` | Bulk-screen up to 50 direct package.json dependencies via metadata for lookalikes, policy blocks, and advisories (sets truncated_at_cap above 50). Use verify_confusion for .npmrc pinning or inspect_package_artifact for tarballs. | `manifest_path, include_dev, max_deps, offline, detail` | Read-only · MCP App Card |
| `get_artifact_report` | List active session reports (section=index, no report_id) or page one stored report section. List sections return next_offset; card/sarif/sbom return byte_offset, next_byte_offset, truncated, and chunk. | `report_id, section*, offset, limit` | Read-only |

## Resources, Templates & Prompts

| Type | URI / Name | MIME / Arguments | Purpose |
| --- | --- | --- | --- |
| Resource | `coldpin://policy/active` | `application/json` | Sanitized active operator policy, SHA-256 hash, authorized root count, and host capabilities (zero secrets). |
| Resource | `coldpin://session/report-index` | `application/json` | Compact sanitized index of up to 25 active session reports (newest first, <= 8 KiB, non-LRU-mutating). |
| Resource | `ui://coldpin/evidence-card.html` | `text/html;profile=mcp-app` | Zero-dependency interactive read-only Title + Info + Evidence card (default-deny CSP, copy-only commands). |
| Template | `coldpin://reports/{report_id}` | `application/json` | Read-only summary of a session-scoped Coldpin report stored in ephemeral memory. |
| Prompt | `vet_before_npx` | `package_spec*, git_dir` | Vet an npm package cold with Coldpin before approving any pinned npx command. |
| Prompt | `investigate_compromised_org` | `package_name*, repo_url` | Identify patient-zero compromise commit and safe rollback anchor or vetted alternative for an npm package. |

## Transport, Concurrency & Schema Pin Guarantees

- **Framing & stdio safety: **Byte-buffered LF/CRLF framing with `1 MiB` cap, `stdout` hijack guard, and `drain` backpressure.
- **3-tier workspace root confinement: **Resolves allowed local roots from operator `COLDPIN_ALLOWED_ROOTS` and MCP `roots/list` (blocking symlink escapes, path traversal, and NTFS ADS).
- **Bounded concurrency & session LRU: **Semaphore caps `maxConcurrent=4` / `maxQueue=16` with `notifications/cancelled` support; ephemeral LRU holds max `25` reports / `30 min` TTL / `15 MiB` cap (never persisted to SQLite).
- **Rug-pull schema pin (SS-11): **Live `tools/list` + `resources/list` + `prompts/list` canonical SHA-256 `4f6bea0303365573...` is verified automatically on every build and self-audit.

---

*Coldpin v1.7.0 (Apache-2.0). Static triage does not replace runtime isolation or human judgment.*
