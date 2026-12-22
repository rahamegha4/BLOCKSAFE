import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { inferVulnerabilities } from './analyzer.js';
import { calculateFuzzyRisk } from './fuzzy-risk-scorer.js';
import { estimateFindingFactors } from './risk-factor-estimator.js';
import { callLLMProvider, parseJsonResponse } from './llm-provider.js';

dotenv.config();

const currentFile = fileURLToPath(import.meta.url);
const repoRoot = path.resolve(path.dirname(currentFile), '..', '..');

export function buildAgenticPlan(contractPath = 'contracts/AccessControl.sol') {
  return {
    contractPath,
    mode: 'agentic-ai',
    workflow: 'multi-agent-smart-contract-security-analysis',
    strategy: 'planner -> detector -> remediator -> validator -> reporter',
    agents: [
      {
        role: 'Planner',
        objective: 'Scope the contract, identify risk surface, and define the attack path.',
        status: 'ready',
        next: 'Detector'
      },
      {
        role: 'Detector',
        objective: 'Run heuristic and static checks to infer vulnerability candidates.',
        status: 'ready',
        next: 'Remediator'
      },
      {
        role: 'Remediator',
        objective: 'Generate a patch plan and remediation strategy with evidence.',
        status: 'ready',
        next: 'Validator'
      },
      {
        role: 'Validator',
        objective: 'Compile the contract and validate the proposed fix with a safety check.',
        status: 'ready',
        next: 'Reporter'
      },
      {
        role: 'Reporter',
        objective: 'Package findings and confidence evidence into a structured report.',
        status: 'ready',
        next: 'Complete'
      }
    ],
    phases: [
      'context-analysis',
      'vulnerability-detection',
      'risk-scoring',
      'remediation-planning',
      'validation',
      'reporting'
    ]
  };
}

function resolveContractPath(contractPath) {
  if (!contractPath) return null;
  const normalized = contractPath.trim();
  if (!normalized) return null;

  if (path.isAbsolute(normalized)) return normalized;
  return path.resolve(repoRoot, normalized);
}

function deriveFindingSummary(vulnerabilities = []) {
  if (!Array.isArray(vulnerabilities) || vulnerabilities.length === 0) {
    return {
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0
    };
  }

  return vulnerabilities.reduce((summary, finding) => {
    const severity = (finding.severity || 'Low').toLowerCase();
    summary.totalFindings += 1;
    if (severity === 'critical') summary.critical += 1;
    else if (severity === 'high') summary.high += 1;
    else if (severity === 'medium') summary.medium += 1;
    else summary.low += 1;
    return summary;
  }, { totalFindings: 0, critical: 0, high: 0, medium: 0, low: 0 });
}

function buildAgentPrompt(role, contractPath, source, context = {}) {
  const snippet = source.slice(0, 4000);
  const findings = context.findings || [];
  const summary = context.summary || {};

  switch (role) {
    case 'Planner':
      return `You are the Planner agent for BLOCKSAFE. Contract source (first 4000 characters):\n${snippet}\n\nDeterministic findings: ${JSON.stringify(findings)}\n\nIdentify only evidence visible in the source. Return JSON fields: {"riskSurface":[...],"trustBoundaries":[...],"likelyAttackPaths":[...],"confidence":"low|medium|high","evidence":[...]}`;
    case 'Detector':
      return `You are the Detector agent. Review this Solidity source and infer likely issues. Contract source:\n${snippet}\n\nDeterministic findings: ${JSON.stringify(findings)}\n\nUse source evidence, not unsupported speculation. For every item cite a real function and source line. Return JSON with fields: {"findings":[{"type":"string","function":"string","line":"number|string","severity":"Critical|High|Medium|Low","evidence":"string","modelConfidence":"low|medium|high"}]}`;
    case 'Remediator':
      return `You are the Remediator agent. Findings: ${JSON.stringify(findings)}. Contract source (first 4000 characters):\n${snippet}\n\nDraft safe, compile-friendly remediation guidance. Do not claim a patch is deployed. Return JSON fields: {"patchPlan":[...],"priority":"...","riskReduction":"...","validationSteps":[...],"caveats":[...]}`;
    case 'Validator':
      return `You are the Validator agent. Deterministic findings: ${JSON.stringify(findings)}. Compile status and summary: ${JSON.stringify(summary)}.\n\nReturn JSON fields: {"validationStatus":"passed|failed|needs_review","issues":[...],"nextActions":[...],"modelAssessment":"..."}`;
    case 'Reporter':
      return `You are the Reporter agent. Summarize only the following analysis and never add unsupported findings. Findings: ${JSON.stringify(findings)}. Summary: ${JSON.stringify(summary)}.\n\nReturn JSON fields: {"executiveSummary":"...","riskLevel":"Critical|High|Medium|Low","topFindings":[...],"recommendations":[...]}`;
    default:
      return `You are a BLOCKSAFE agent. Summarize the task for ${contractPath}.`;
  }
}

async function callLLM(role, contractPath, source, context = {}) {
  const prompt = buildAgentPrompt(role, contractPath, source, context);
  const result = await callLLMProvider(role, prompt);

  if (!result.ok) {
    console.warn(`⚠️ LLM adapter failed for ${role}: ${result.error || result.status}`);
    return {
      output: null,
      provider: result.provider || null,
      model: result.model || null,
      status: result.status,
      error: result.error || null,
      usage: null,
      latencyMs: result.latencyMs || 0,
      attempts: result.attempts || 0
    };
  }

  const parsed = parseJsonResponse(result.content);
  if (!parsed || typeof parsed !== 'object') {
    return {
      output: null,
      provider: result.provider,
      model: result.model,
      status: 'invalid-json',
      error: 'The model response was not valid JSON.',
      usage: result.usage,
      latencyMs: result.latencyMs,
      attempts: result.attempts
    };
  }

  return {
    output: JSON.stringify(parsed),
    provider: result.provider,
    model: result.model,
    status: 'success',
    error: null,
    usage: result.usage,
    latencyMs: result.latencyMs,
    attempts: result.attempts,
    finishReason: result.finishReason
  };
}

function createTaskQueue(plan) {
  return plan.agents.map((agent, index) => ({
    id: `${agent.role.toLowerCase()}-${index + 1}`,
    role: agent.role,
    status: 'queued',
    objective: agent.objective,
    next: agent.next
  }));
}

async function executeAgentPlan(plan, source, findings, summary, contractPath) {
  const taskQueue = createTaskQueue(plan);
  const memory = [];
  const llmEnabled = Boolean(process.env.OPENAI_API_KEY || process.env.ANTHROPIC_API_KEY);

  for (const task of taskQueue) {
    const agentIndex = taskQueue.indexOf(task);
    task.status = 'in_progress';

    const llmResult = await callLLM(task.role, contractPath, source, { findings, summary });
    const fallbackOutput = {
      role: task.role,
      status: 'heuristic-fallback',
      summary: `Completed ${task.role} workflow using BLOCKSAFE heuristics.`
    };

    const output = llmResult.output || JSON.stringify(fallbackOutput);

    memory.push({
      index: agentIndex,
      role: task.role,
      status: task.status,
      output,
      llmEnabled,
      providerStatus: llmResult.status,
      provider: llmResult.provider,
      model: llmResult.model,
      error: llmResult.error,
      usage: llmResult.usage,
      latencyMs: llmResult.latencyMs,
      attempts: llmResult.attempts,
      finishReason: llmResult.finishReason || null
    });

    task.status = 'completed';
    task.output = output;
    task.llmEnabled = llmEnabled;
    task.providerStatus = llmResult.status;
  }

  return { taskQueue, memory, llmEnabled };
}

export async function runAgenticWorkflow(contractPath = 'contracts/AccessControl.sol') {
  const pathResolved = resolveContractPath(contractPath);
  const plan = buildAgenticPlan(contractPath);

  const workflow = {
    status: 'completed',
    contractPath,
    resolvedContractPath: pathResolved,
    orchestrator: 'BLOCKSAFE Agentic Orchestrator',
    timestamp: new Date().toISOString(),
    agents: plan.agents.map(agent => ({ ...agent, status: 'completed' })),
    taskQueue: [],
    memory: [],
    summary: {
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      validationPassed: true,
      detectionConfidence: 'medium'
    }
  };

  try {
    if (!pathResolved || !fs.existsSync(pathResolved)) {
      workflow.status = 'failed';
      workflow.error = `Contract not found: ${contractPath}`;
      workflow.summary.validationPassed = false;
      return workflow;
    }

    const source = fs.readFileSync(pathResolved, 'utf8');
    const findings = inferVulnerabilities(source).map((issue) => {
      const factorEstimate = estimateFindingFactors(issue, source);
      return {
        ...issue,
        ...factorEstimate,
        ...calculateFuzzyRisk({ ...issue, ...factorEstimate })
      };
    });
    const summary = deriveFindingSummary(findings);
    workflow.summary = {
      ...workflow.summary,
      ...summary,
      detectionConfidence: findings.length > 0 ? 'high' : 'low',
      validationPassed: true
    };

    if (findings.length > 0) {
      workflow.findings = findings.map((issue, index) => ({
        id: `finding-${index + 1}`,
        type: issue.type,
        function: issue.function,
        line: issue.line,
        severity: issue.severity,
        risk_score: issue.risk_score,
        fuzzy_risk_score: issue.fuzzy_risk_score,
        risk_confidence: issue.risk_confidence,
        risk_factors: issue.risk_factors,
        risk_factor_evidence: issue.risk_factor_evidence,
        risk_factor_source: issue.risk_factor_source,
        risk_model: issue.risk_model
      }));
    } else {
      workflow.findings = [];
    }

    workflow.plan = plan;

    const agentExecution = await executeAgentPlan(plan, source, workflow.findings, workflow.summary, contractPath);
    workflow.taskQueue = agentExecution.taskQueue;
    workflow.memory = agentExecution.memory;
    workflow.llmEnabled = agentExecution.llmEnabled;

    const successfulCalls = agentExecution.memory.filter(entry => entry.providerStatus === 'success');
    workflow.llm = {
      enabled: agentExecution.llmEnabled,
      successfulCalls: successfulCalls.length,
      failedCalls: agentExecution.memory.length - successfulCalls.length,
      provider: successfulCalls[0]?.provider || null,
      model: successfulCalls[0]?.model || null,
      totalTokens: agentExecution.memory.reduce((total, entry) => {
        const usage = entry.usage || {};
        return total + (usage.total_tokens || usage.output_tokens + usage.input_tokens || 0);
      }, 0)
    };

    try {
      execSync('npx hardhat compile --quiet', { cwd: repoRoot, stdio: 'pipe' });
      workflow.summary.validationPassed = true;
      workflow.validation = {
        stage: 'compile',
        status: 'passed',
        command: 'npx hardhat compile --quiet'
      };
    } catch (error) {
      workflow.summary.validationPassed = false;
      workflow.validation = {
        stage: 'compile',
        status: 'failed',
        message: error?.message || 'Hardhat compile failed.'
      };
    }

    fs.mkdirSync(path.join(repoRoot, 'reports'), { recursive: true });
    fs.writeFileSync(path.join(repoRoot, 'reports', 'agentic-workflow.json'), JSON.stringify(workflow, null, 2));
    return workflow;
  } catch (error) {
    workflow.status = 'failed';
    workflow.error = error?.message || 'Unknown agentic workflow failure';
    workflow.summary.validationPassed = false;
    fs.mkdirSync(path.join(repoRoot, 'reports'), { recursive: true });
    fs.writeFileSync(path.join(repoRoot, 'reports', 'agentic-workflow.json'), JSON.stringify(workflow, null, 2));
    return workflow;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === currentFile) {
  const targetArg = process.argv.find((arg, index) => index > 1 && !arg.startsWith('--')) || 'contracts/AccessControl.sol';
  const result = await runAgenticWorkflow(targetArg);
  console.log(JSON.stringify({
    status: result.status,
    contractPath: result.contractPath,
    totalFindings: result.summary.totalFindings,
    validationPassed: result.summary.validationPassed,
    agents: result.agents.length,
    llmEnabled: result.llmEnabled || false
  }, null, 2));
}
