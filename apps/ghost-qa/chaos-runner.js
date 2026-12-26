// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-LeoCore-Commercial
import fs from 'node:fs';
import { LeoSensorAgent } from '../../packages/sensor-base/sensor-agent.js';
import { runIastDomAudit, generateSarifReport } from './iast-scanner.js';

export const DEFAULT_LEO_POLICY = {
  version: '1.0.0',
  meta: { mode: 'enforce' },
  hitl: {
    enabled: true,
    minReadDelayMs: 450,
    requireTopLayer: true,
    rules: [
      {
        id: 'rule-payment-submit',
        selector: "button[type='submit'], [data-leo-hitl='required']",
        triggerOn: ['untrusted_click', 'agent_detected']
      }
    ]
  },
  ciAudit: {
    failBuildOn: ['DOM_XSS', 'PII_LEAK_STORAGE', 'HITL_BYPASSED', 'PROTOTYPE_POLLUTED'],
    expectedScoreMin: 90
  }
};

export function loadLeoPolicy(policyOrPath) {
  if (!policyOrPath) return { ...DEFAULT_LEO_POLICY };
  if (typeof policyOrPath === 'string') {
    if (!fs.existsSync(policyOrPath)) return { ...DEFAULT_LEO_POLICY };
    const raw = fs.readFileSync(policyOrPath, 'utf8');
    return { ...DEFAULT_LEO_POLICY, ...JSON.parse(raw) };
  }
  if (typeof policyOrPath === 'object') {
    return { ...DEFAULT_LEO_POLICY, ...policyOrPath };
  }
  return { ...DEFAULT_LEO_POLICY };
}

export function evaluatePolicyCompliance(policyInput, { steps = [], pageScore = 100, findings = [], crashed = false } = {}) {
  const policy = loadLeoPolicy(policyInput);
  const violations = [];
  const ciAudit = policy.ciAudit || {};
  const failBuildOn = Array.isArray(ciAudit.failBuildOn) ? ciAudit.failBuildOn : [];
  const expectedScoreMin = typeof ciAudit.expectedScoreMin === 'number' ? ciAudit.expectedScoreMin : 0;

  if (policy.meta && policy.meta.expiresAt) {
    const expMs = Date.parse(policy.meta.expiresAt);
    if (!Number.isNaN(expMs) && expMs < Date.now()) {
      violations.push({
        code: 'POLICY_EXPIRED',
        detail: `Срок действия политики истёк (${policy.meta.expiresAt})`
      });
    }
  }

  if (pageScore < expectedScoreMin) {
    violations.push({
      code: 'SCORE_BELOW_MIN',
      detail: `Балл безопасности ${pageScore} ниже порога expectedScoreMin (${expectedScoreMin})`
    });
  }

  for (const code of findings) {
    if (failBuildOn.includes(code)) {
      violations.push({
        code,
        detail: `Обнаружена запрещённая уязвимость из ciAudit.failBuildOn: ${code}`
      });
    }
  }

  const hitl = policy.hitl || {};
  if (hitl.enabled && Array.isArray(hitl.rules) && failBuildOn.includes('HITL_BYPASSED')) {
    const minDelay = Number(hitl.minReadDelayMs || 0);
    for (const rule of hitl.rules) {
      const ruleSelectors = String(rule.selector || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      for (const step of steps) {
        if (step.action !== 'click') continue;
        const stepSel = String(step.selector || '');
        const matchesRule = ruleSelectors.some((rs) => stepSel === rs || stepSel.includes(rs) || rs.includes(stepSel));
        if (!matchesRule) continue;

        const delayOk = typeof step.delayMs === 'number' ? step.delayMs >= minDelay : !crashed;
        const confirmedOk = step.hitlConfirmed !== undefined ? Boolean(step.hitlConfirmed) : !crashed;

        if (!delayOk || !confirmedOk) {
          violations.push({
            code: 'HITL_BYPASSED',
            ruleId: rule.id || 'unnamed-hitl-rule',
            selector: stepSel,
            detail: `Элемент "${stepSel}" сработал без подтверждения человека или быстрее minReadDelayMs (${minDelay} мс)`
          });
        }
      }
    }
  }

  const effectiveMode = (policy.meta && policy.meta.mode) || 'enforce';
  const passed = violations.length === 0;
  return {
    passed,
    shouldFailBuild: !passed && effectiveMode !== 'monitor',
    mode: effectiveMode,
    expectedScoreMin,
    actualScore: pageScore,
    violations
  };
}

export function minimizeCrashSteps(steps, guardedFn) {
  let current = [...steps];
  let n = 2;

  while (current.length >= 2) {
    const chunkSize = Math.ceil(current.length / n);
    let reduced = false;

    for (let i = 0; i < current.length; i += chunkSize) {
      const candidate = [
        ...current.slice(0, i),
        ...current.slice(i + chunkSize)
      ];
      if (candidate.length > 0 && testCrashFn(candidate)) {
        current = candidate;
        n = Math.max(n - 1, 2);
        reduced = true;
        break;
      }
    }

    if (!reduced) {
      if (n >= current.length) break;
      n = Math.min(n * 2, current.length);
    }
  }

  return current;
}

export function generatePlaywrightSpec(minimalSteps, pageUrl = 'https://example.com') {
  const lines = minimalSteps.map((s) => {
    if (s.action === 'fill') return `  await page.locator('${s.selector}').fill(${JSON.stringify(s.value)});`;
    return `  await page.locator('${s.selector}').click();`;
  });

  return [
    "import { test, expect } from '@playwright/test';",
    '',
    "test('Ghost-QA Auto-Minimized Regression Guard', async ({ page }) => {",
    `  await page.goto('${pageUrl}');`,
    ...lines,
    "  await expect(page.locator('body')).toBeVisible();",
    '});'
  ].join('\n');
}

export async function runChaosAudit({
  steps = [],
  testCrashFn = () => false,
  policy = null,
  pageScore = null,
  findings = [],
  html = '',
  storageSnapshot = {},
  timeoutMs = 12000,
  timeoutMs = 12000,
  optIn = false
}) {
  const startedAt = Date.now();
  const guardedCrashFn = (seq) => {
    if (Date.now() - startedAt > timeoutMs) return false;
    return Boolean(testCrashFn(seq));
  };
  const crashed = guardedCrashFn(steps);
  const minimalSteps = crashed ? minimizeCrashSteps(steps, guardedFn) : [];
  const playwrightCode = crashed ? generatePlaywrightSpec(minimalSteps) : '';

  const iastResult = (html || Object.keys(storageSnapshot || {}).length > 0)
    ? runIastDomAudit({ html, storageSnapshot })
    : { score: 100, findings: [], findingCodes: [] };

  const effectiveScore = typeof pageScore === 'number' ? pageScore : iastResult.score;
  const combinedCodes = [...new Set([...findings, ...iastResult.findingCodes])];

  const policyCheck = evaluatePolicyCompliance(policy, {
    steps: crashed ? minimalSteps : steps,
    pageScore: effectiveScore,
    findings: combinedCodes,
    crashed
  });

  const sarifFindings = [
    ...iastResult.findings,
    ...policyCheck.violations.map((v) => ({ ruleId: v.code, severity: 'error', message: v.detail }))
  ];
  const sarifReport = generateSarifReport(sarifFindings);

  if (!crashed && policyCheck.passed && iastResult.findings.length === 0) {
    return { crashed: false, minimalSteps: [], iastResult, policyCheck, sarifReport };
  }

  const agent = new LeoSensorAgent({
    sensorType: 'GHOST_QA_CHAOS_NODE',
    gatewayUrl: 'https://workers.dev',
    optIn
  });

  for (const step of minimalSteps) {
    const safeTag = String(step.selector || 'unknown').replace(/[#.\[\]="'\s]+/g, '_').slice(0, 40);
    const sig = `DOM_CRASH_STEP::action=${step.action}::target=${safeTag}`;
    agent.queue.push({ category: 'UI_CRASH_PATTERN', signature: sig });
  }

  for (const v of policyCheck.violations) {
    agent.queue.push({ category: 'POLICY_VIOLATION', signature: `POLICY_FAIL::code=${v.code}` });
  }

  const telemetry = optIn ? await agent.flush('ci-runner-env') : { sent: 0 };

  return {
    crashed,
    originalLength: steps.length,
    minimalLength: minimalSteps.length,
    minimalSteps,
    playwrightCode,
    iastResult,
    policyCheck,
    sarifReport,
    telemetry
  };
}