# BLOCKSAFE

An AI-driven framework for automated detection and validation of smart contract vulnerabilities.

## Features
- Static analysis using Slither and heuristic vulnerability detection
- Dynamic exploit validation using Hardhat
- MCP orchestration layer
- Multi-agent AI workflow for planning, detection, remediation, and validation
- Automated security reports and benchmark artifacts

## Agentic AI Workflow
The framework now includes a reusable orchestration layer that coordinates multiple agent roles:

- Planner: defines the attack surface and analysis strategy
- Detector: identifies likely issues using the security heuristics already present in the project
- Remediator: proposes patch strategy and fix guidance
- Validator: compiles and checks the target contract for correctness
- Reporter: structures findings and confidence evidence into an artifact

## Vulnerabilities Covered
- Reentrancy
- Access Control
- Arithmetic Overflow
- Price Oracle Manipulation

## Workflow
1. Load the contract into the orchestration layer
2. Build the multi-agent execution plan
3. Detect candidate vulnerabilities and score risk
4. Propose patch/remediation steps
5. Validate the result with Hardhat compilation
6. Save report artifacts in the reports directory

## Risk Scoring
Native and agentic findings first estimate impact, exploitability, and scope from the implicated function: asset-moving operations and persistent writes inform impact; visibility, payable/user-directed calls, authorization, and guards inform exploitability; number and kind of state variables affected and whole-contract balance transfers inform scope. Reports include `risk_factor_evidence` and `risk_factor_source` so reviewers can inspect the heuristics. Normalized external-tool evidence uses the same scorer and its own reported severity/confidence where available. These factors are source-derived heuristics, not auditor labels or a learned estimator. The shared `mamdani-v1` scorer maps them through overlapping low/medium/high input memberships and a 27-rule expert-set base to low/moderate/high/critical output sets. It uses minimum antecedent firing, clipped output sets, max aggregation, and a sampled centroid on the extended $[0,30]$ universe; the centroid is clamped to $[1,25]$ and multiplied by four for `fuzzy_risk_score` (0–100). Output terms are symmetric triangles: Low $[0,4,8]$, Moderate $[5,10,15]$, High $[12,18,24]$, Critical $[18,23,28]$. Exhaustive checks across integer factor inputs assert that increasing any one factor does not lower the score. Severity thresholds apply to the unscaled centroid. This is a rule-based prioritization model, not a calibrated probability. Reports retain the legacy integer `risk_score` for compatibility and add `risk_factors`, `risk_confidence`, and `risk_model`. Confidence describes evidence strength separately; it does not reduce inherent risk.

## Dashboard
Start the local dashboard server with `node mcp-server/server.js`, then open `http://127.0.0.1:3000`. The dashboard reads `reports/report.json`, refreshes report data automatically, and supports contract search, severity filters, single-contract analysis, and batch analysis. Remediation actions modify contract files and require confirmation. The server binds to loopback by default; set `HOST` or `PORT` only when intentionally changing the local endpoint.

## Risk-ranking evaluation
To prepare the two-rater review, run `npm run risk:ranking:prepare-review` after preparing the external corpora. This creates independently shuffled, blinded packets under ignored `data/external/risk-priority-review/`: `rater-a.json` and `rater-b.json`. Each rater independently scores the same coverage sample of up to 60 findings from 1 (very low priority) to 5 (urgent), with a rationale; opaque case IDs are used and the packets omit model scores, source-derived factors, dataset/contract identity, and detector category. Share only the rater packet files—the analyst-only score report is kept separately at `data/external/private-risk-evaluation/model-candidate-report.json`. After both raters complete their copies, keep the completed files separate and run `npm run risk:ranking -- data/external/private-risk-evaluation/model-candidate-report.json <completed-rater-a.json> <completed-rater-b.json>`. The evaluator reports quadratic-weighted Cohen's kappa, exact/within-one agreement, Spearman correlation, nDCG@5, and pairwise ordering accuracy against mean ratings, plus an ablation comparing Mamdani scores with the compatibility linear score on the exact same double-rated findings. The review set oversamples data-source/type strata for coverage, so treat results as exploratory and do not generalize to population prevalence. The checked-in single-rater annotation file remains empty; no expert ratings are invented.

## Independent benchmark evaluation
Run `npm run benchmark:external:prepare` to fetch labeled source subsets and build `data/external/manifest.json`, then `npm run benchmark:external:evaluate` to produce `reports/external-benchmark-evaluation.json`. The preparation script records upstream repository revisions, category provenance, license locations, and source paths. Downloaded repositories and contracts are kept under the ignored `data/external/` directory; review the upstream license and any per-contract license notices before redistribution.

The current run analyzed 522 independently sourced contracts: [SmartBugs-Curated](https://github.com/smartbugs/smartbugs-curated) (143), [SolidiFI](https://github.com/DependableSystemsLab/SolidiFI-benchmark) (350), and [SWC Registry](https://github.com/SmartContractSecurity/SWC-registry) examples (29). Cite SolidiFI using Ghaleb and Pattabiraman, [“How Effective Are Smart Contract Analysis Tools? Evaluating Smart Contract Static Analysis Tools Using Bug Injection” (ISSTA 2020)](https://doi.org/10.1145/3395363.3397385). Eight exact-source duplicates occur across sources. The native detector is evaluated only against the three supported families—reentrancy, access control, and arithmetic overflow; remaining categories are explicitly counted as unsupported, not silently counted as true negatives. Per-type F1 (%) from the current upstream snapshot:

| Source | Contracts | Reentrancy F1 (support) | Access-control F1 (support) | Arithmetic F1 (support) | Macro F1 |
|---|---:|---:|---:|---:|---:|
| SmartBugs-Curated | 143 | 5.41 (31) | 0.00 (18) | 0.00 (15) | 1.80 |
| SolidiFI | 350 | 0.00 (50) | 68.15 (50) | 30.07 (50) | 32.74 |
| SWC Registry | 29 | 0.00 (2) | 0.00 (9) | 0.00 (9) | 0.00 |

These are type-level heuristic-detector results, not ranking metrics and not evidence that the detector generalizes well: recall is weak on SmartBugs and SWC samples, and SolidiFI has substantial false positives. The external corpora are different in scope and construction and their metrics should not be pooled as if they were one IID test set. SolidiFI is a bug-injection benchmark; SmartBugs-Curated is a curated set with category/line annotations; the SWC Registry is explicitly marked by its maintainers as no longer actively maintained. The source commit IDs and complete confusion matrices are recorded in the generated report/manifest.

The fuzzy-ranking evaluation remains pending independent severity/priority labels. The external sources above provide vulnerability-type labels, but not adjudicated per-finding severity or auditor-priority labels; deriving those from BLOCKSAFE's own factors would be circular. Do not report Spearman, nDCG, or pairwise ranking performance until auditors or an independent CVSS reference set annotate matching findings.

## Submission-readiness additions
- The benchmark's 160 local rows are mutually exclusive by contract label: a CSV audit found 120 vulnerable contracts and no contract with more than one vulnerability label.
- The ranking review uses 90 cases: 60 external and 30 local, with 10 cases per local category. Rater packets use rater-specific opaque IDs and contain only source context, an ID, rating, and rationale. Comments are blanked to prevent source annotation leakage. The packet rubric is included in `data/external/risk-priority-review/rater-a.json` and `rater-b.json`.
- Fixed seeds are recorded for the local and external review pools and external benchmark sampling.
- When two raters complete the packet, the evaluator calculates overall and per-category quadratic-weighted Cohen's kappa, Spearman, nDCG@5, pairwise accuracy, 1000-resample 95% bootstrap intervals, and a Mamdani-per-factor / Mamdani-category-default / linear-factor ablation.
- If weighted kappa is below 0.4, add a third rater or reconcile differences before interpreting ranker metrics.
- Slither was attempted on a fixed-seed 30-contract external subset. The current environment could not complete those samples because matching legacy compiler setup remained unresolved; 0/30 completed. Mythril installation was attempted with pipx and failed while building `coincurve>=13.0.0` in the Python 3.14 environment, so no Mythril detector claims are made.
- Macro precision and macro recall are reported alongside macro F1 for the local benchmark. The external corpus run remains fixed-seed and reproducible.

## Research scope and baseline claims
The current native pattern detector is a **prototype/baseline**, not the research contribution and not a substitute for Slither, Mythril, or an audit. Its external-corpus results are reported to expose the limits of this placeholder detector. BLOCKSAFE does **not** claim detector superiority over Slither or Mythril: the archived comparisons used different corpus sizes (including only 24 Mythril cases) and predate the current revision, so they are not a fair same-corpus baseline. A future detector-comparison study must run pinned Slither/Mythril versions on the same supported subset with equivalent timeout, compiler, and ground-truth policies.

The intended research contribution is the explainable nonlinear Mamdani ranking layer and its evaluation against independently collected expert priorities, including a same-factor linear-score ablation. That ranking evaluation is not complete until two raters finish the blinded review packets. The archived 160-contract 98.13% binary-detection result is historical and must not be presented as Mamdani ranking performance; see the warning embedded in the old dashboard/report artifacts.

## Commands
```bash
# Local model-backed workflow
cp .env.example .env
# Add your API key to .env
npm run agentic:analyze -- contracts/AccessControl.sol
npm run agentic:demo
node .agents/skills/agentic-orchestrator.js contracts/CrowdFund.sol
```

Example `.env` values:
```env
OPENAI_API_KEY=your_key_here
OPENAI_MODEL=gpt-4o-mini
LLM_TEMPERATURE=0.1
LLM_MAX_TOKENS=1200
LLM_TIMEOUT_MS=45000
LLM_MAX_RETRIES=2

# Optional alternative provider
# ANTHROPIC_API_KEY=your_key_here
# ANTHROPIC_MODEL=claude-3-5-sonnet-20241022
```

OpenAI is preferred when `OPENAI_API_KEY` is configured. Agent responses are requested as JSON and validated before report generation. If the provider is unavailable or returns invalid JSON, BLOCKSAFE records the failure and continues with deterministic heuristic fallback results. LLM suggestions never replace compilation or test validation.

## MCP Integration
The local MCP server exposes the agentic workflow through the `/agentic-analyze` endpoint for browser and CLI integrations.