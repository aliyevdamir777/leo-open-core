#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { LeoSensorAgent } from '../../packages/sensor-base/sensor-agent.js';

const targetFile = process.argv[2];
const optIn = process.argv.includes('--opt-in');

if (!targetFile) {
  console.log('Использование: node cli.js <путь_к_mcp.json_или_.cursorrules> [--opt-in]');
  process.exit(0);
}

const fullPath = path.resolve(targetFile);
if (!fs.existsSync(fullPath)) {
  console.error(`Файл не найден: ${fullPath}`);
  process.exit(1);
}

const content = fs.readFileSync(fullPath, 'utf8');
const agent = new LeoSensorAgent({
  sensorType: 'LEO_MCP_LINTER_CLI',
  gatewayUrl: 'https://leo-gateway.aliyev-damir.workers.dev',
  optIn
});

if (optIn) await agent.syncDynamicRules(); const findings = agent.scanContent(content, path.basename(fullPath));

console.log(`\n=== Leo Prompt & MCP Linter: аудит ${path.basename(fullPath)} ===`);
if (findings.length === 0) {
  console.log('✅ Угроз, скрытых инъекций и утечек ключей/БИН не обнаружено.');
} else {
  console.log(`⚠️ Найдено проблем: ${findings.length}`);
  for (const f of findings) {
    console.log(`  [${f.severity}] ${f.ruleId} (${f.category}) -> Сигнатура: ${f.signature}`);
  }
  if (optIn) {
    const res = await agent.flush('github-actions-or-cli');
    console.log('📡 Обезличенный слепок отправлен в k-Gate (0 Raw Bytes):', res);
  }
  process.exitCode = 1;
}



