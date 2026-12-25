import { LeoSensorAgent } from '../../packages/sensor-base/sensor-agent.js';

/**
 * Алгоритм дельта-минимизации Зеллера (ddmin):
 * сокращает длинную цепочку шагов до минимального набора, воспроизводящего сбой
 */
export function minimizeCrashSteps(steps, testCrashFn) {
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

/**
 * Генератор готового регрессионного теста для Playwright
 */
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

/**
 * Запуск фаззинга сценария с отправкой обезличенного слепка поломки в k-Gate
 */
export async function runChaosAudit({ steps, testCrashFn, optIn = false }) {
  if (!testCrashFn(steps)) {
    return { crashed: false, minimalSteps: [] };
  }

  const minimalSteps = minimizeCrashSteps(steps, testCrashFn);
  const playwrightCode = generatePlaywrightSpec(minimalSteps);

  const agent = new LeoSensorAgent({
    sensorType: 'GHOST_QA_CHAOS_NODE',
    gatewayUrl: 'https://leo-gateway.aliyev-damir.workers.dev',
    optIn
  });

  for (const step of minimalSteps) {
    // В слепок уходит только тип события и абстрактный тег (без значений и URL клиента!)
    const safeTag = String(step.selector || 'unknown').replace(/[#.\[\]="'\s]+/g, '_').slice(0, 40);
    const sig = `DOM_CRASH_STEP::action=${step.action}::target=${safeTag}`;
    agent.queue.push({ category: 'UI_CRASH_PATTERN', signature: sig });
  }

  const telemetry = optIn ? await agent.flush('ci-runner-env') : { sent: 0 };

  return {
    crashed: true,
    originalLength: steps.length,
    minimalLength: minimalSteps.length,
    minimalSteps,
    playwrightCode,
    telemetry
  };
}

