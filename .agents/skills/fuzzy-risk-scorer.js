import { getIssueMetadata } from './issue-metadata.js';

const FUZZY_LEVELS = [
  { name: 'low', center: 1 },
  { name: 'medium', center: 3 },
  { name: 'high', center: 5 }
];

const INPUT_LEVELS = FUZZY_LEVELS.map(({ name }) => name);
const OUTPUT_DOMAIN = { min: 0, max: 30, step: 0.1 };

// Expert-set Mamdani consequents: each row is impact, each column is
// exploitability, and each 3-item cell maps low/medium/high scope to an
// output linguistic term. High impact + high exploitability escalates more
// aggressively than an additive weighted score.
const RULE_BASE = {
  low: {
    low: ['low', 'low', 'moderate'],
    medium: ['low', 'moderate', 'high'],
    high: ['moderate', 'high', 'high']
  },
  medium: {
    low: ['low', 'moderate', 'high'],
    medium: ['moderate', 'high', 'high'],
    high: ['high', 'high', 'critical']
  },
  high: {
    low: ['moderate', 'high', 'high'],
    medium: ['high', 'high', 'critical'],
    high: ['high', 'critical', 'critical']
  }
};

// Symmetric triangular output sets on an extended universe. The final
// centroid is clamped back to the legacy 1–25 risk scale.
const OUTPUT_SETS = {
  low: [0, 4, 4, 8],
  moderate: [5, 10, 10, 15],
  high: [12, 18, 18, 24],
  critical: [18, 23, 23, 28]
};

const ISSUE_TYPE_ALIASES = {
  reentrancy: 'Reentrancy vulnerability',
  access_control: 'Access control issue',
  arithmetic_overflow: 'Arithmetic overflow',
  oracle_manipulation: 'Price oracle manipulation'
};

const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

function membership(value, level) {
  if (level === 'low') return clamp((3 - value) / 2, 0, 1);
  if (level === 'medium') return clamp(1 - Math.abs(value - 3) / 2, 0, 1);
  return clamp((value - 3) / 2, 0, 1);
}

function normalizeDimension(value, fallback = 3) {
  if (typeof value === 'number' && Number.isFinite(value)) return clamp(value, 1, 5);

  const text = String(value ?? '').toLowerCase();
  const severityValues = {
    informational: 1,
    info: 1,
    negligible: 1,
    low: 2,
    medium: 3,
    moderate: 3,
    high: 4,
    critical: 5
  };
  return severityValues[text] ?? fallback;
}

function normalizeConfidence(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const normalized = value > 1 ? value / 100 : value;
    return clamp(normalized, 0, 1);
  }

  const levels = { low: 0.4, medium: 0.7, moderate: 0.7, high: 0.9, very_high: 0.98 };
  return levels[String(value ?? '').toLowerCase()] ?? 0.7;
}

function trapezoidMembership(value, [a, b, c, d]) {
  if (value < a || value > d) return 0;
  if (value >= b && value <= c) return 1;
  if (value < b) return b === a ? 1 : (value - a) / (b - a);
  return d === c ? 1 : (d - value) / (d - c);
}

function inputMemberships(value) {
  return {
    low: membership(value, 'low'),
    medium: membership(value, 'medium'),
    high: membership(value, 'high')
  };
}

function inferMamdaniRisk(factors) {
  const memberships = {
    impact: inputMemberships(factors.impact),
    exploitability: inputMemberships(factors.exploitability),
    scope: inputMemberships(factors.scope)
  };
  const rules = [];

  for (const impact of INPUT_LEVELS) {
    for (const exploitability of INPUT_LEVELS) {
      for (const scope of INPUT_LEVELS) {
        const firingStrength = Math.min(
          memberships.impact[impact],
          memberships.exploitability[exploitability],
          memberships.scope[scope]
        );
        if (firingStrength > 0) {
          rules.push({
            consequent: RULE_BASE[impact][exploitability][INPUT_LEVELS.indexOf(scope)],
            firingStrength
          });
        }
      }
    }
  }

  let weightedArea = 0;
  let area = 0;
  const { min, max, step } = OUTPUT_DOMAIN;
  for (let value = min; value <= max + Number.EPSILON; value += step) {
    const aggregateMembership = rules.reduce((maximum, rule) => {
      const consequentMembership = trapezoidMembership(value, OUTPUT_SETS[rule.consequent]);
      return Math.max(maximum, Math.min(rule.firingStrength, consequentMembership));
    }, 0);
    weightedArea += value * aggregateMembership;
    area += aggregateMembership;
  }

  return area > 0 ? weightedArea / area : 5;
}

function getSeverity(score) {
  if (score >= 20) return 'Critical';
  if (score >= 12) return 'High';
  if (score >= 6) return 'Medium';
  return 'Low';
}

/**
 * Score a finding using expert-defined Mamdani min-max inference and centroid
 * defuzzification. Risk dimensions use overlapping low/medium/high sets;
 * consequents are clipped, max-aggregated, then centroid-defuzzified.
 */
export function calculateFuzzyRisk(finding = {}) {
  const rawType = String(finding.type || finding.vulnerability_type || '');
  const canonicalType = ISSUE_TYPE_ALIASES[rawType.toLowerCase()] || rawType;
  const metadata = getIssueMetadata(canonicalType);
  const defaults = metadata?.severity || { impact: 3, exploit: 3, scope: 2 };

  const factors = {
    impact: normalizeDimension(finding.impact, defaults.impact),
    exploitability: normalizeDimension(finding.exploitability ?? finding.exploit, defaults.exploit),
    scope: normalizeDimension(finding.scope, defaults.scope)
  };
  const score = clamp(inferMamdaniRisk(factors), 1, 25);
  const legacyScore = 2 * factors.impact + 2 * factors.exploitability + factors.scope;
  const confidenceScore = normalizeConfidence(finding.confidence ?? finding.modelConfidence);

  return {
    severity: getSeverity(score),
    risk_score: Math.round(legacyScore),
    fuzzy_risk_score: Number((score * 4).toFixed(1)),
    risk_confidence: Number(confidenceScore.toFixed(2)),
    risk_factors: {
      impact: Number(factors.impact.toFixed(2)),
      exploitability: Number(factors.exploitability.toFixed(2)),
      scope: Number(factors.scope.toFixed(2))
    },
    ...(Array.isArray(finding.risk_factor_evidence) ? { risk_factor_evidence: finding.risk_factor_evidence } : {}),
    ...(finding.risk_factor_source ? { risk_factor_source: finding.risk_factor_source } : {}),
    risk_model: 'mamdani-v1'
  };
}
