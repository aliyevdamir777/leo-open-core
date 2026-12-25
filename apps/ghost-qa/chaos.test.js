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
