import test from 'node:test';
import assert from 'node:assert/strict';
import { runChaosAudit } from './chaos-runner.js';

test('Алгоритм Зеллера (ddmin) сжимает 8 шагов до 2 критических и генерирует Playwright тест', async () => {
  const noisySteps = [
    { action: 'click', selector: 'nav.header' },
    { action: 'fill', selector: 'input[name="iin"]', value: '900101300017' }, // Критический шаг 1
    { action: 'click', selector: 'div.banner' },
    { action: 'click', selector: 'span.tooltip' },
    { action: 'fill', selector: 'input[name="note"]', value: 'test' },
    { action: 'click', selector: 'button.submit-pay' }, // Критический шаг 2 (падает без задержки)
    { action: 'click', selector: 'footer.links' },
    { action: 'click', selector: 'div.modal-close' }
  ];

  // Имитируем баг: интерфейс падает, если fill(iin) идёт перед click(submit-pay)
  const isCrash = (seq) => {
    const iinIdx = seq.findIndex(s => s.selector === 'input[name="iin"]');
    const payIdx = seq.findIndex(s => s.selector === 'button.submit-pay');
    return iinIdx !== -1 && payIdx !== -1 && iinIdx < payIdx;
  };

  const report = await runChaosAudit({ steps: noisySteps, testCrashFn: isCrash, optIn: true });

  assert.equal(report.crashed, true);
  assert.equal(report.minimalLength, 2);
  assert.ok(report.playwrightCode.includes('@playwright/test'));
  console.log('📉 Сжатие сценария ddmin: 8 шагов ->', report.minimalLength, 'шага. Ответ k-Gate:', report.telemetry);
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

  // Сценарий 1: автоклик без задержки (delayMs: 30 < 450) и низкий рейтинг (75 < 90)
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

  // Сценарий 2: пользователь подтвердил действие вручную (delayMs: 600 >= 450) и рейтинг 95 >= 90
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