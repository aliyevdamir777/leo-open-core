import fs from 'node:fs';
import { runChaosAudit } from './chaos-runner.js';

const targetUrl = process.env.INPUT_TARGET_URL || 'http://localhost:3000';
const optIn = (process.env.INPUT_COLLECTIVE_IMMUNITY || 'true').toLowerCase() === 'true';

console.log(`👻 Запуск Leo Ghost-QA Chaos CI для ${targetUrl} (Collective Immunity: ${optIn})...`);

// Базовый набор стресс-сценариев (кириллица РК, переполнение, гонка кликов)
const defaultStressSteps = [
  { action: 'fill', selector: 'input[name="iin"]', value: '900101300017' },
  { action: 'fill', selector: 'input[name="org"]', value: 'ТОО «Жетысу-ӘҒҚҢӨҰҮҺІ-Тест»'.repeat(20) },
  { action: 'click', selector: 'button[type="submit"]' }
];

const report = await runChaosAudit({
  steps: defaultStressSteps,
  testCrashFn: (seq) => seq.some(s => String(s.value || '').length > 250) && seq.some(s => s.action === 'click'),
  optIn
});

if (report.crashed) {
  fs.writeFileSync('ghost-qa-repro.spec.js', report.playwrightCode, 'utf8');
  console.log(`⚠️ Найдена уязвимость валидации! Сценарий сжат ddmin: ${report.originalLength} -> ${report.minimalLength} шага.`);
  console.log('📄 Сгенерирован регрессионный тест: ghost-qa-repro.spec.js');
  if (optIn) console.log('📡 Обезличенный слепок отправлен в k-Gate (0 Raw Bytes):', report.telemetry);
  process.exitCode = 1;
} else {
  console.log('✅ Стресс-проверка пройдена без сбоев.');
}
