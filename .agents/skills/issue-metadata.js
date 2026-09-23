const ISSUE_METADATA = {
  'Reentrancy vulnerability': {
    category: 'State Management',
    minimumCondition: 'External call + state update after',
    rootCause: 'State updated after external call',
    explanation: 'External call before state update allows attacker to re-enter function and drain funds.',
    fix: 'Use checks-effects-interactions or ReentrancyGuard.',
    attackFlow: 'call → external transfer → re-enter → drain',
    severity: {
      impact: 5,
      exploit: 5,
      scope: 3
    },
    patchSummary: [
      'Applied a reentrancy guard to the vulnerable external-call function',
      'Prevented recursive re-entry by locking the function during execution',
      'Validated the patched contract compiles'
    ],
    afterAttackFlow: 'call → nonReentrant guard → revert → attack blocked',
    reentrancyGuard: {
      modifierName: 'nonReentrant',
      guardMessage: 'ReentrancyGuard: reentrant call'
    }
  },
  'Access control issue': {
    category: 'Authorization',
    minimumCondition: 'Missing authorization',
    rootCause: 'No access restriction',
    explanation: 'Critical function lacks access restriction allowing unauthorized execution.',
    fix: 'Restrict with require(msg.sender == owner).',
    attackFlow: 'call → no auth → execute → exploit',
    severity: {
      impact: 4,
      exploit: 4,
      scope: 3
    },
    patchSummary: [
      'Added owner authorization guard to {function}()',
      'Preserved contract structure and function flow',
      'Validated fix with dedicated access validation test'
    ],
    afterAttackFlow: 'call → auth check → revert → attack blocked',
    authCheck: {
      requireSnippet: 'require(msg.sender == owner, "Not authorized");'
    }
  },
  'Price oracle manipulation': {
    category: 'Oracle',
    minimumCondition: 'Untrusted oracle price used without validation',
    rootCause: 'Unsafe reliance on external price data',
    explanation: 'The contract uses oracle price values without checking freshness or plausibility, allowing manipulated feeds to control economic decisions.',
    fix: 'Validate oracle data with freshness and sanity checks before use.',
    attackFlow: 'attacker manipulates oracle price → contract reads bad price → incorrect collateral calculation → drain funds',
    severity: {
      impact: 5,
      exploit: 4,
      scope: 4
    },
    patchSummary: [
      'Added oracle price validity checks to the vulnerable borrow function',
      'Required the price feed to be recent and positive before using it',
      'Validated the patched contract compiles'
    ],
    afterAttackFlow: 'attacker manipulates feed → invalid price rejected → transaction reverts'
  },
  'Arithmetic overflow': {
    category: 'Arithmetic',
    minimumCondition: 'Unchecked arithmetic',
    rootCause: 'Unsafe arithmetic',
    explanation: 'Arithmetic may exceed storage limits causing incorrect values.',
    fix: 'Use Solidity ^0.8.x or SafeMath.',
    attackFlow: 'large input → overflow → wrong state',
    severity: {
      impact: 3,
      exploit: 3,
      scope: 2
    },
    patchSummary: [
      'Replaced narrow integer types with uint256 to prevent wraparound overflow',
      'Preserved contract structure and function flow',
      'Validated fix with dedicated overflow validation test'
    ],
    afterAttackFlow: 'large input → uint256-safe arithmetic → no wraparound'
  }
};

export function getIssueMetadata(issueType) {
  return ISSUE_METADATA[issueType] || null;
}

export function getIssueTypes() {
  return Object.keys(ISSUE_METADATA);
}

export function getIssueStatusLabel(status) {
  return status === 'SUCCESS' ? 'FIXED' : 'FAILED';
}

export function getFixedContractSuffix() {
  return '_fixed.sol';
}

export function getDefaultRemediationStatus() {
  return 'PENDING';
}
