# Graph Report - .  (2026-06-24)

## Corpus Check
- Corpus is ~22,491 words - fits in a single context window. You may not need a graph.

## Summary
- 296 nodes · 548 edges · 16 communities (12 shown, 4 thin omitted)
- Extraction: 99% EXTRACTED · 1% INFERRED · 0% AMBIGUOUS · INFERRED: 6 edges (avg confidence: 0.83)
- Token cost: 43,447 input · 0 output

## Community Hubs (Navigation)
- [[_COMMUNITY_Sentinel & Herald (Scan Loop + Alerts)|Sentinel & Herald (Scan Loop + Alerts)]]
- [[_COMMUNITY_UIUX Design-System Generator (skill)|UI/UX Design-System Generator (skill)]]
- [[_COMMUNITY_HTTP Probe & CMSCheck Dispatch|HTTP Probe & CMS/Check Dispatch]]
- [[_COMMUNITY_Paznic Domain Concepts (Roadmap)|Paznic Domain Concepts (Roadmap)]]
- [[_COMMUNITY_NPM Package Dependencies|NPM Package Dependencies]]
- [[_COMMUNITY_AI Provider & Diagnostician|AI Provider & Diagnostician]]
- [[_COMMUNITY_UIUX BM25 Search Engine (skill)|UI/UX BM25 Search Engine (skill)]]
- [[_COMMUNITY_TypeScript Config|TypeScript Config]]
- [[_COMMUNITY_Domain Verification (lib + UI)|Domain Verification (lib + UI)]]
- [[_COMMUNITY_Auth, SSL Check & API Routes|Auth, SSL Check & API Routes]]
- [[_COMMUNITY_Vercel Function Config|Vercel Function Config]]
- [[_COMMUNITY_Root Layout|Root Layout]]
- [[_COMMUNITY_Home Page|Home Page]]
- [[_COMMUNITY_UIUX Search Output Formatting (skill)|UI/UX Search Output Formatting (skill)]]
- [[_COMMUNITY_UIUX Design Concepts (skill)|UI/UX Design Concepts (skill)]]
- [[_COMMUNITY_Next.js Config|Next.js Config]]

## God Nodes (most connected - your core abstractions)
1. `compilerOptions` - 16 edges
2. `db()` - 15 edges
3. `RawFinding` - 15 edges
4. `Site` - 12 edges
5. `DesignSystemGenerator` - 11 edges
6. `rawHttp()` - 9 edges
7. `Paznic` - 9 edges
8. `Sentinel (Scanner)` - 9 edges
9. `_search_csv()` - 8 edges
10. `scanSite()` - 8 edges

## Surprising Connections (you probably didn't know these)
- `GET()` --calls--> `isAuthorized()`  [EXTRACTED]
  app/api/agents/sentinel/route.ts → lib/auth.ts
- `GET()` --calls--> `unauthorized()`  [EXTRACTED]
  app/api/agents/sentinel/route.ts → lib/auth.ts
- `POST()` --calls--> `db()`  [EXTRACTED]
  app/api/sites/route.ts → lib/supabase.ts
- `POST()` --calls--> `runVerification()`  [EXTRACTED]
  app/api/sites/verify/route.ts → lib/verification.ts
- `Paznic` --references--> `Insight (Weekly Digests)`  [EXTRACTED]
  README.md → docs/ROADMAP.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Six AI Agents Architecture** — docs_roadmap_foreman, docs_roadmap_sentinel, docs_roadmap_diagnostician, docs_roadmap_herald, docs_roadmap_medic, docs_roadmap_insight [EXTRACTED 1.00]
- **MVP Passive Check Suite** — docs_roadmap_ssl_check, docs_roadmap_security_headers_check, docs_roadmap_uptime_check, docs_roadmap_cms_version_check, docs_roadmap_dns_email_check [EXTRACTED 1.00]
- **Scan Pipeline Cost Control Flow** — docs_roadmap_scan_pipeline, docs_roadmap_findings_diff, docs_roadmap_diagnostician, docs_roadmap_cost_control [INFERRED 0.85]

## Communities (16 total, 4 thin omitted)

### Community 0 - "Sentinel & Herald (Scan Loop + Alerts)"
Cohesion: 0.08
Nodes (44): Explanation, persistExplanations(), AlertInput, buildAlertHtml(), escapeHtml(), sendAlertIfNeeded(), shouldAlert(), runSentinel() (+36 more)

### Community 1 - "UI/UX Design-System Generator (skill)"
Cohesion: 0.09
Nodes (25): DesignSystemGenerator, _detect_page_type(), format_ascii_box(), format_markdown(), format_master_md(), format_page_override_md(), generate_design_system(), _generate_intelligent_overrides() (+17 more)

### Community 2 - "HTTP Probe & CMS/Check Dispatch"
Cohesion: 0.13
Nodes (25): errorString(), HttpProbe, rawHttp(), readCapped(), guarded(), compareVersions(), DetectedCms, detectFromGenerator() (+17 more)

### Community 3 - "Paznic Domain Concepts (Roadmap)"
Cohesion: 0.11
Nodes (31): Anthropic Claude Integration, Outdated CMS Version Check, AI Cost Control (frequency/diff-gate/batching), Diagnostician (AI Analysis), Diff Key (site_id, check_type, fingerprint), Email/Domain DNS Records Check, Domain Verification Flow (DNS TXT / well-known file), Findings Diff (new/changed/resolved/active) (+23 more)

### Community 4 - "NPM Package Dependencies"
Cohesion: 0.08
Nodes (24): dependencies, @anthropic-ai/sdk, next, react, react-dom, @supabase/supabase-js, zod, description (+16 more)

### Community 5 - "AI Provider & Diagnostician"
Cohesion: 0.14
Nodes (12): explainFindings(), ExplanationSchema, ResponseSchema, stripFences(), complete(), CompletionResult, claude(), env (+4 more)

### Community 6 - "UI/UX BM25 Search Engine (skill)"
Cohesion: 0.15
Nodes (15): BM25, detect_domain(), _load_csv(), Lowercase, split, remove punctuation, filter short words, Build BM25 index from documents, Score all documents against query, Load CSV and return list of dicts, Core search function using BM25 (+7 more)

### Community 7 - "TypeScript Config"
Cohesion: 0.10
Nodes (19): compilerOptions, allowJs, esModuleInterop, incremental, isolatedModules, jsx, lib, module (+11 more)

### Community 8 - "Domain Verification (lib + UI)"
Cohesion: 0.16
Nodes (14): checkDnsTxt(), checkFile(), getVerificationView(), runVerification(), VerificationResult, VerificationView, card, codeBox (+6 more)

### Community 9 - "Auth, SSL Check & API Routes"
Cohesion: 0.23
Nodes (11): isAuthorized(), timingSafeEqual(), unauthorized(), generateToken(), verificationInstructions, CertFetcher, CertInfo, fetchCertificate() (+3 more)

### Community 10 - "Vercel Function Config"
Cohesion: 0.40
Nodes (4): maxDuration, functions, app/api/agents/sentinel/route.ts, $schema

### Community 14 - "UI/UX Design Concepts (skill)"
Cohesion: 0.67
Nodes (3): Accessibility Guidelines, Design System Generation (--design-system), UI/UX Pro Max Design Intelligence

## Knowledge Gaps
- **79 isolated node(s):** `TIERS`, `metadata`, `bodyStyle`, `metadata`, `metadata` (+74 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `db()` connect `Sentinel & Herald (Scan Loop + Alerts)` to `Domain Verification (lib + UI)`, `Auth, SSL Check & API Routes`, `AI Provider & Diagnostician`?**
  _High betweenness centrality (0.023) - this node is a cross-community bridge._
- **Why does `search()` connect `UI/UX BM25 Search Engine (skill)` to `UI/UX Design-System Generator (skill)`?**
  _High betweenness centrality (0.016) - this node is a cross-community bridge._
- **Why does `RawFinding` connect `Sentinel & Herald (Scan Loop + Alerts)` to `Auth, SSL Check & API Routes`, `HTTP Probe & CMS/Check Dispatch`, `AI Provider & Diagnostician`?**
  _High betweenness centrality (0.014) - this node is a cross-community bridge._
- **What connects `BM25 ranking algorithm for text search`, `Lowercase, split, remove punctuation, filter short words`, `Build BM25 index from documents` to the rest of the system?**
  _106 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Sentinel & Herald (Scan Loop + Alerts)` be split into smaller, more focused modules?**
  _Cohesion score 0.08469449485783424 - nodes in this community are weakly interconnected._
- **Should `UI/UX Design-System Generator (skill)` be split into smaller, more focused modules?**
  _Cohesion score 0.0855614973262032 - nodes in this community are weakly interconnected._
- **Should `HTTP Probe & CMS/Check Dispatch` be split into smaller, more focused modules?**
  _Cohesion score 0.13118279569892474 - nodes in this community are weakly interconnected._