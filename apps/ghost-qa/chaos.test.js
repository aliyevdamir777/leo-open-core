import test from 'node:test';
import assert from 'node:assert/strict';
import { runChaosAudit } from './chaos-runner.js';
import { runIastDomAudit, runPassiveAudit, generateSarifReport } from './iast-scanner.js';

test('Алгоритм Зеллера (ddmin) сжимает 8 шагов до 2 критических и генерирует Playwright тест', async () => {
  const noisySteps = [
    { action: 'click', selector: 'nav.header' },
    { action: 'fill', selector: 'input[name="iin"]', value: '900101300017' },
    { action: 'click', selector: 'div.banner' },
    { action: 'click', selector: 'span.tooltip' },
    { action: 'fill', selector: 'input[name="note"]', value: 'test' },
    { action: 'click', selector: 'button.submit-pay' },
    { action: 'click', selector: 'footer.links' },
    { action: 'click', selector: 'div.modal-close' }
  ];

  const isCrash = (seq) => {
    const iinIdx = seq.findIndex(s => s.selector === 'input[name="iin"]');
    const payIdx = seq.findIndex(s => s.selector === 'button.submit-pay');
    return iinIdx !== -1 && payIdx !== -1 && iinIdx < payIdx;
  };

  const report = await runChaosAudit({ steps: noisySteps, testCrashFn: isCrash, optIn: true });

  assert.equal(report.crashed, true);
  assert.equal(report.minimalLength, 2);
  assert.ok(report.playwrightCode.includes('@playwright/test'));
});

test('Проверка единой политики leo-policy.json: ловит обход HITL и провал порога expectedScoreMin', async () => {
  const customPolicy = {
    version: '1.0.0',
    meta: { domain: '*.client-bank.kz', mode: 'enforce' },
    hitl: {
      enabled: true,
      minReadDelayMs: 450,
      rules: [
        { id: 'rule-pay', selector: 'button.submit-pay', triggerOn: ['untrusted_click'] }
      ]
    },
    ciAudit: {
      failBuildOn: ['DOM_XSS', 'HITL_BYPASSED'],
      expectedScoreMin: 90
    }
  };

  const badReport = await runChaosAudit({
    steps: [{ action: 'click', selector: 'button.submit-pay', delayMs: 30, hitlConfirmed: false }],
    testCrashFn: () => false,
    policy: customPolicy,
    pageScore: 75,
    optIn: false
  });

  assert.equal(badReport.policyCheck.passed, false);
  assert.ok(badReport.policyCheck.violations.some(v => v.code === 'HITL_BYPASSED'));
  assert.ok(badReport.policyCheck.violations.some(v => v.code === 'SCORE_BELOW_MIN'));

  const goodReport = await runChaosAudit({
    steps: [{ action: 'click', selector: 'button.submit-pay', delayMs: 600, hitlConfirmed: true }],
    testCrashFn: () => false,
    policy: customPolicy,
    pageScore: 95,
    optIn: false
  });

  assert.equal(goodReport.policyCheck.passed, true);
  assert.equal(goodReport.policyCheck.violations.length, 0);
});

test('IAST/DAST сканер ловит DOM XSS, утечку ИИН в localStorage, target="_blank" и строит SARIF 2.1.0', () => {
  const vulnerableHtml = `
    <div id="app"></div>
    <a href="https://partner.kz" target="_blank">Partner</a>
    <button class="pay-btn"></button>
    <script>document.getElementById('app').innerHTML = location.hash;</script>
  `;
  const storage = { user_profile: '{"iin":"900101300017","token":"sk_live_998877665544"}' };

  const passive = runPassiveAudit({ html: vulnerableHtml, url: 'https://client-bank.kz' });
  const iast = runIastDomAudit({ html: vulnerableHtml, storageSnapshot: storage });

  assert.ok(iast.findingCodes.includes('DOM_XSS'));
  assert.ok(iast.findingCodes.includes('PII_LEAK_STORAGE'));
  assert.ok(iast.findingCodes.includes('TABNABBING_UNSAFE_BLANK'));
  assert.ok(iast.findingCodes.includes('AGENT_UX_UNLABELED_BUTTON'));

  assert.equal(passive.draftPolicy.meta.domain, 'client-bank.kz');
  assert.equal(passive.draftPolicy.hitl.rules.length, 2);

  const sarif = generateSarifReport(iast.findings, 'checkout.html');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 4);
});