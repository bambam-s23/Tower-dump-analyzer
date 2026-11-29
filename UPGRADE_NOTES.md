# Upgrade notes

## v2.0
See 'Version 2.0 changes' in README.md. Highlights: hardened auth, per-user/case isolation, hash-chained audit log, safer bulk import, common-numbers and impossible-travel analytics, tests, Docker and CI.

## v1.x
Implemented in this ZIP: Investigation Replay, chronological timeline API, cross-file shared-value analysis, data-quality checks, conservative natural-language query parsing, evidence custody history view, and login form submission fix. Existing core modules are retained.

The README lists the remaining enterprise-grade items that are not yet implemented. In particular, do not treat the current build as production-ready or claim full 2FA, encryption-at-rest, case-level RBAC, collaboration, external integrations, or advanced ML.

## v2.3
Added Mobile Location Intelligence (consent-based GPS sharing, CDR tower analysis, location map/history) and the Smart Motion UI skin (`theme-smart.css`, `motion.js`). New DB tables `location_requests` and `location_points` are created automatically; existing databases are migrated non-destructively. See README 'Version 2.3'.
