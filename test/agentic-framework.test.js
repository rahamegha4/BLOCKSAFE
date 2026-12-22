import test from 'node:test';
import assert from 'node:assert/strict';
import { buildAgenticPlan, runAgenticWorkflow } from '../.agents/skills/agentic-orchestrator.js';

test('buildAgenticPlan should produce a structured multi-agent plan', () => {
  const contractPath = 'contracts/AccessControl.sol';
  const plan = buildAgenticPlan(contractPath);

  assert.equal(plan.contractPath, contractPath);
  assert.ok(Array.isArray(plan.agents));
  assert.ok(plan.agents.length >= 4);
  assert.ok(plan.agents.some(agent => agent.role === 'Planner'));
  assert.ok(plan.agents.some(agent => agent.role === 'Detector'));
  assert.ok(plan.agents.some(agent => agent.role === 'Remediator'));
  assert.ok(plan.agents.some(agent => agent.role === 'Validator'));
});

test('runAgenticWorkflow should return a valid execution summary', async () => {
  const result = await runAgenticWorkflow('contracts/AccessControl.sol');

  assert.equal(result.status, 'completed');
  assert.equal(result.contractPath, 'contracts/AccessControl.sol');
  assert.ok(Array.isArray(result.agents));
  assert.ok(Array.isArray(result.taskQueue));
  assert.ok(Array.isArray(result.memory));
  assert.ok(result.summary);
  assert.ok(result.summary.totalFindings >= 0);

  const accessControlFinding = result.findings.find(finding => finding.type === 'Access control issue');
  assert.ok(accessControlFinding, 'expected the shared deterministic finding');
  assert.equal(accessControlFinding.severity, 'Critical');
  assert.equal(accessControlFinding.risk_score, 23);
  assert.equal(accessControlFinding.risk_model, 'mamdani-v1');
});
