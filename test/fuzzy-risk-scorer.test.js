import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateFuzzyRisk } from '../.agents/skills/fuzzy-risk-scorer.js';
import { estimateFindingFactors } from '../.agents/skills/risk-factor-estimator.js';

const metadataScores = [
  { type: 'Reentrancy vulnerability', risk_score: 23 },
  { type: 'Access control issue', risk_score: 19 },
  { type: 'Arithmetic overflow', risk_score: 14 }
];

test('fuzzy scoring preserves legacy severity bands and risk scores', () => {
  for (const expected of metadataScores) {
    const result = calculateFuzzyRisk({ type: expected.type });
    assert.equal(result.risk_score, expected.risk_score);
    assert.equal(result.risk_model, 'mamdani-v1');
    assert.ok(result.fuzzy_risk_score >= 0 && result.fuzzy_risk_score <= 100);
    assert.ok(result.risk_confidence >= 0 && result.risk_confidence <= 1);
    assert.deepEqual(Object.keys(result.risk_factors), ['impact', 'exploitability', 'scope']);
  }
});

test('fuzzy inference handles fractional inputs and is monotonic with risk factors', () => {
  const lower = calculateFuzzyRisk({ impact: 2.5, exploitability: 2.5, scope: 2.5 });
  const higher = calculateFuzzyRisk({ impact: 3.5, exploitability: 3.5, scope: 3.5 });

  assert.ok(Number.isFinite(lower.fuzzy_risk_score));
  assert.ok(higher.fuzzy_risk_score > lower.fuzzy_risk_score);
});

test('Mamdani score never decreases when one integer risk factor increases', () => {
  for (let impact = 1; impact <= 5; impact += 1) {
    for (let exploitability = 1; exploitability <= 5; exploitability += 1) {
      for (let scope = 1; scope <= 5; scope += 1) {
        const score = calculateFuzzyRisk({ impact, exploitability, scope }).fuzzy_risk_score;
        if (impact < 5) assert.ok(calculateFuzzyRisk({ impact: impact + 1, exploitability, scope }).fuzzy_risk_score >= score);
        if (exploitability < 5) assert.ok(calculateFuzzyRisk({ impact, exploitability: exploitability + 1, scope }).fuzzy_risk_score >= score);
        if (scope < 5) assert.ok(calculateFuzzyRisk({ impact, exploitability, scope: scope + 1 }).fuzzy_risk_score >= score);
      }
    }
  }
});

test('high impact and exploitability add a fuzzy interaction premium', () => {
  const result = calculateFuzzyRisk({ type: 'Reentrancy vulnerability' });

  assert.equal(result.risk_score, 23, 'legacy risk_score remains unchanged');
  assert.ok(result.fuzzy_risk_score >= 72, 'high impact and exploitability should map to the critical fuzzy region');
  assert.equal(result.severity, 'Critical');
});

test('Mamdani rule interactions make the score response nonlinear', () => {
  const impactChangeAtLowExploitability = calculateFuzzyRisk({ impact: 3, exploitability: 1, scope: 3 }).fuzzy_risk_score
    - calculateFuzzyRisk({ impact: 2, exploitability: 1, scope: 3 }).fuzzy_risk_score;
  const impactChangeAtHighExploitability = calculateFuzzyRisk({ impact: 3, exploitability: 5, scope: 3 }).fuzzy_risk_score
    - calculateFuzzyRisk({ impact: 2, exploitability: 5, scope: 3 }).fuzzy_risk_score;

  assert.notEqual(impactChangeAtLowExploitability, impactChangeAtHighExploitability);
});

test('source-derived factors and scores vary across same-category findings', () => {
  const narrowSource = `contract Narrow {
    mapping(address => uint256) balances;
    function withdraw() public {
      uint256 amount = balances[msg.sender];
      (bool ok, ) = msg.sender.call{value: amount}("");
      require(ok);
      balances[msg.sender] = 0;
    }
  }`;
  const broadSource = `contract Broad {
    mapping(address => uint256) balances;
    uint256 totalFunds;
    bool locked;
    function withdraw() public {
      uint256 amount = address(this).balance;
      (bool ok, ) = msg.sender.call{value: amount}("");
      require(ok);
      balances[msg.sender] = 0;
      totalFunds = 0;
      locked = false;
    }
  }`;
  const finding = { type: 'Reentrancy vulnerability', function: 'withdraw' };
  const narrowFactors = estimateFindingFactors(finding, narrowSource);
  const broadFactors = estimateFindingFactors(finding, broadSource);
  const narrowScore = calculateFuzzyRisk({ ...finding, ...narrowFactors });
  const broadScore = calculateFuzzyRisk({ ...finding, ...broadFactors });

  assert.notDeepEqual(narrowFactors, broadFactors);
  assert.notEqual(narrowScore.fuzzy_risk_score, broadScore.fuzzy_risk_score);
  assert.ok(narrowFactors.risk_factor_evidence.length >= 3);
  assert.equal(narrowFactors.risk_factor_source, 'implicated-function-source');
});

test('confidence changes the confidence estimate, not inherent risk severity', () => {
  const lowConfidence = calculateFuzzyRisk({ type: 'Access control issue', confidence: 'low' });
  const highConfidence = calculateFuzzyRisk({ type: 'Access control issue', confidence: 'high' });

  assert.equal(lowConfidence.risk_score, highConfidence.risk_score);
  assert.equal(lowConfidence.fuzzy_risk_score, highConfidence.fuzzy_risk_score);
  assert.ok(highConfidence.risk_confidence > lowConfidence.risk_confidence);
});

test('fuzzy scoring accepts normalized external-tool vulnerability names', () => {
  const result = calculateFuzzyRisk({ vulnerability_type: 'arithmetic_overflow' });
  assert.equal(result.risk_score, 14);
  assert.equal(result.severity, 'High');
});
