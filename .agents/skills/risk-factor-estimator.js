const STATE_DECLARATION = /\b(?:u?int(?:\d+)?|address|bool|bytes(?:\d+)?|string|mapping\s*\([^;]+?\)|[A-Z]\w*(?:\s*\[\])?)\s+(?:public\s+|private\s+|internal\s+|external\s+|constant\s+|immutable\s+|payable\s+)*(\w+)\b/g;
const LOCAL_DECLARATION = /\b(?:u?int(?:\d+)?|address|bool|bytes(?:\d+)?|string|bool|var)\s+(?:payable\s+)?(\w+)\b/g;
const WRITE_EXPRESSION = /\b([A-Za-z_$][\w$]*)\s*(?:\[[^\]]+\])?\s*(?:\+=|-=|\*=|\/=|=(?!=)|\+\+|--)/g;
const ASSET_EFFECT = /\b(?:transfer|send|call\s*\{|withdraw|deposit|mint|burn|borrow|repay|liquidat|collateral|balance|funds|token|ether|owner|admin|role)\b/i;
const AUTHORIZATION = /\bonlyowner\b|\bonlyadmin\b|\bonlyrole\b|require\s*\(\s*msg\.sender\s*==|_checkrole\s*\(/i;
const REENTRANCY_GUARD = /\bnonreentrant\b|\breentrancyguard\b/i;

const clamp = (value) => Math.min(5, Math.max(1, value));
const unique = (values) => [...new Set(values)];

function findFunctionBody(source, functionName) {
  if (!functionName || functionName === 'unknown') return null;
  const escapedName = functionName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const declaration = new RegExp(`\\bfunction\\s+${escapedName}\\s*\\(`, 'i').exec(source);
  if (!declaration) return null;

  const openBrace = source.indexOf('{', declaration.index);
  if (openBrace < 0) return null;
  let depth = 0;
  for (let cursor = openBrace; cursor < source.length; cursor += 1) {
    if (source[cursor] === '{') depth += 1;
    if (source[cursor] === '}') {
      depth -= 1;
      if (depth === 0) return source.slice(declaration.index, cursor + 1);
    }
  }
  return source.slice(declaration.index);
}

function getWrittenStateVariables(body, source) {
  if (!body) return [];
  const declarations = [...source.matchAll(STATE_DECLARATION)].map((match) => match[1]);
  const locals = new Set([...body.matchAll(LOCAL_DECLARATION)].map((match) => match[1]));
  const stateNames = new Set(declarations.filter((name) => !locals.has(name)));
  const writes = [];
  for (const match of body.matchAll(WRITE_EXPRESSION)) {
    if (stateNames.has(match[1])) writes.push(match[1]);
  }
  return unique(writes);
}

/**
 * Estimate per-finding impact, exploitability, and scope from the implicated
 * function's source evidence. This is intentionally transparent heuristic
 * extraction, not a learned or formally calibrated severity model.
 */
export function estimateFindingFactors(finding = {}, source = '') {
  const body = findFunctionBody(source, finding.function);
  const code = body || source;
  const lower = code.toLowerCase();
  const evidence = [];
  const writes = getWrittenStateVariables(body, source);
  const mappingsWritten = writes.filter((name) => {
    const declaration = new RegExp(`\\bmapping\\s*\\([^;]*\\)\\s*(?:public\\s+|private\\s+|internal\\s+)*${name}\\b`, 'i');
    return declaration.test(source);
  });

  let impact;
  if (ASSET_EFFECT.test(code) || /selfdestruct\s*\(/i.test(code)) {
    impact = 5;
    evidence.push('Function contains an asset-moving, privileged, or funds-related operation.');
  } else if (writes.length >= 2) {
    impact = 4;
    evidence.push(`Function writes ${writes.length} persistent state variable(s): ${writes.join(', ')}.`);
  } else if (writes.length === 1) {
    impact = 3;
    evidence.push(`Function writes persistent state variable ${writes[0]}.`);
  } else {
    impact = 2;
    evidence.push('No asset-moving operation or persistent state write was found in the implicated function.');
  }

  const header = code.slice(0, Math.max(code.indexOf('{'), 0) + 1);
  const externallyCallable = /\b(?:public|external)\b/i.test(header);
  const payable = /\bpayable\b/i.test(header);
  const userDirectedCall = /msg\.sender\s*\.\s*(?:call|send|transfer)|payable\s*\(\s*msg\.sender\s*\)/i.test(code);
  const transfersContractBalance = /address\s*\(\s*this\s*\)\s*\.\s*balance/i.test(code);
  const hasAuthorization = AUTHORIZATION.test(code);
  const hasReentrancyGuard = REENTRANCY_GUARD.test(code);

  let exploitability = externallyCallable ? 4 : 2;
  evidence.push(externallyCallable
    ? 'Function is public or external and can be called from outside the contract.'
    : 'Function is not declared public or external.');
  if (payable || userDirectedCall || /msg\.value/.test(code)) {
    exploitability += 1;
    evidence.push('Function accepts value or directs an external call to the caller.');
  }
  if (hasAuthorization) {
    exploitability -= 1;
    evidence.push('Function includes an authorization check or role modifier.');
  }
  if (hasReentrancyGuard) {
    exploitability -= 2;
    evidence.push('Function includes a reentrancy guard.');
  }
  exploitability = clamp(exploitability);

  let scope;
  if (mappingsWritten.length >= 2 || writes.length >= 4) {
    scope = 5;
    evidence.push(`Function affects multiple state mappings or ${writes.length} state variables.`);
  } else if (writes.length >= 3 || mappingsWritten.length === 1 && writes.length >= 2) {
    scope = 4;
    evidence.push(`Function affects ${writes.length} state variables, including ${mappingsWritten.length} mapping(s).`);
  } else if (writes.length === 2) {
    scope = 3;
    evidence.push(`Function affects ${writes.length} state variables.`);
  } else if (transfersContractBalance) {
    scope = 3;
    evidence.push('Function can transfer the contract-wide balance, beyond a single caller-specific state entry.');
  } else {
    scope = 2;
    evidence.push(writes.length === 1
      ? `Function affects only ${writes[0]}.`
      : 'No persistent state variable write was identified.');
  }

  return {
    impact,
    exploitability,
    scope,
    risk_factor_evidence: evidence,
    risk_factor_source: body ? 'implicated-function-source' : 'contract-source-fallback'
  };
}
