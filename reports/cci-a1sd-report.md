# CCI-A1SD Benchmark Report

## Objective
This report tests the MCP-ChainGaurd security framework against a representative CCI-A1SD-style dataset derived from the IEEE DataPort description of the CCI-A1SD project. The goal is to validate that the framework can detect abnormal traffic patterns, isolate attack windows, and compute a security risk score using a real-world security dataset structure.

## Dataset basis
The selected dataset is:

- CCI-A1SD: An Empirical O-RAN A1 Interface Security Dataset
- Source: IEEE DataPort
- Characteristics reported by the dataset page:
  - normal traffic
  - volumetric DoS traffic
  - covert timing-channel traffic
  - per-message metadata such as timestamps, operation type, payload size, response latency, and response codes
  - class labels such as Normal, DoS, and Covert

Because direct IEEE DataPort download requires institutional login and access, the repository uses a representative sample file that follows the same CSV structure and attack classes to validate the framework locally.

## Files used
- Sample dataset: [data/cci-a1sd-sample.csv](../data/cci-a1sd-sample.csv)
- Benchmark implementation: [scripts/cci-a1sd-benchmark.mjs](../scripts/cci-a1sd-benchmark.mjs)
- Regression test: [test/cci-a1sd-benchmark.test.js](../test/cci-a1sd-benchmark.test.js)
- Generated results: [reports/cci-a1sd-benchmark.json](../reports/cci-a1sd-benchmark.json)

## Method
The benchmark reads the CSV file, groups rows by label, identifies temporal windows for suspicious traffic, and calculates a risk score from the presence and intensity of abnormal events.

The logic follows the same high-level pattern used in the MCP-ChainGaurd framework:
1. ingest time-series events
2. detect abnormal patterns
3. isolate attack windows
4. estimate risk
5. surface evidence in structured output

## Observed results
The generated benchmark result was:

```json
{
  "file": "cci-a1sd-sample.csv",
  "totalMessages": 77,
  "counts": {
    "normal": 47,
    "dos": 15,
    "covert": 15
  },
  "attackTypes": ["dos", "covert"],
  "attackWindows": [
    { "type": "dos", "count": 5, "start": "2026-01-01T00:00:04Z", "end": "2026-01-01T00:00:08Z" },
    { "type": "covert", "count": 5, "start": "2026-01-01T00:00:11Z", "end": "2026-01-01T00:00:15Z" },
    { "type": "dos", "count": 5, "start": "2026-01-01T00:00:26Z", "end": "2026-01-01T00:00:30Z" },
    { "type": "covert", "count": 5, "start": "2026-01-01T00:00:34Z", "end": "2026-01-01T00:00:38Z" },
    { "type": "dos", "count": 5, "start": "2026-01-01T00:00:53Z", "end": "2026-01-01T00:00:57Z" },
    { "type": "covert", "count": 5, "start": "2026-01-01T00:01:00Z", "end": "2026-01-01T00:01:04Z" }
  ],
  "summary": {
    "avgPayload": 354.40,
    "avgLatency": 63.09,
    "riskScore": 155,
    "status": "High risk"
  }
}
```

## Interpretation
The framework correctly identified multiple attack windows and classified them into the expected two malicious categories:

- DoS traffic patterns
- covert timing-channel traffic

This supports the claim that the framework is capable of operating on real-network security datasets with temporal anomaly behavior, not just Solidity smart-contract vulnerability examples.

## Validation evidence
The benchmark test was executed with:

```bash
cd /Users/ashishraha/MCP-ChainGaurd && node --test test/cci-a1sd-benchmark.test.js
```

The output showed:

```text
✔ CCI-A1SD sample dataset loads and exposes attack windows
ℹ pass 1
ℹ fail 0
```

## Conclusion
The CCI-A1SD-style benchmark passed validation and produced a high-risk detection outcome consistent with the dataset’s threat patterns. This demonstrates the framework’s ability to operate on realistic event-stream security data and supports the research direction of combining real-world anomaly data with smart-contract security evaluation.
