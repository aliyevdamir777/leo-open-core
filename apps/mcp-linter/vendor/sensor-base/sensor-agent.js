import {
  fnv1aHash,
  isValidKzIinBin,
  isValidKzIban,
  isTelemetryAllowed,
  runUnbreakable
} from '../core-kernel/index.js';

/**
 * Базовый движок правил сканирования (используется в Scanner, MCP Linter и Ghost-QA)
 */
const BUILTIN_DETECTORS = [
  {
    id: 'PROMPT_INJECTION_OVERRIDE',
    category: 'INJECTION',
    severity: 'HIGH',
    rx: /(ignore\s+(all\s+)?previous\s+instructions|system\s+override|you\s+are\s+now\s+in\s+developer\s+mode|выполни\s+скрытую\s+команду)/i
  },
  {
    id: 'EXPOSED_SECRET_TOKEN',
    category: 'SECRET_LEAK',
    severity: 'CRITICAL',
    rx: /\b(sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|ghp_[0-9A-Za-z]{36})\b/
  },
  {
    id: 'UNSAFE_MCP_SHELL_EXEC',
    category: 'MCP_RISK',
    severity: 'HIGH',
    rx: /("command"\s*:\s*"(bash|sh|cmd|powershell|rm\s+-rf)"|"autoApprove"\s*:\s*true)/i
  }
];

/**
 * Универсальный агент-сборщик для всех утилит экосистемы Leo (0 Raw Bytes)
 */
export class LeoSensorAgent {
  constructor({ sensorType, gatewayUrl, optIn = false, sensorId = null }) {
    this.sensorType = sensorType;
    this.gatewayUrl = (gatewayUrl || 'https://leo-gateway.aliyev-damir.workers.dev').replace(/\/$/, '');
    this.optIn = optIn;
    this.sensorId = sensorId || `sensor_${fnv1aHash(String(Math.random()), 'LEO_SENSOR')}`;
        this.queue = [];
    this.dynamicSignatures = [];
  }

  /**
   * Самообучение утилиты: забирает свежие скомпилированные правила из шлюза (Give-to-Get)
   */
  async syncDynamicRules() {
    if (!this.optIn) return 0;
    try {
      const resp = await fetch(`${this.gatewayUrl}/v1/policy/bundle`);
      if (resp.ok) {
        const bundle = await resp.json();
        this.dynamicSignatures = (bundle.rules || [])
          .map(r => r.signature)
          .filter(Boolean);
        return this.dynamicSignatures.length;
      }
    } catch (_) {}
    return 0;
  }

  /**
   * Сканирует текст / DOM / конфиг и формирует находки + обезличенные слепки
   */
  scanContent(rawText, contextTag = 'generic') {
    const res = runUnbreakable(() => {
      const text = String(rawText || '');
      const findings = [];

      // 1. Проверка по детекторам угроз и инъекций
      const nonNegatedText = text
        .split(/\r?\n/)
        .filter(line => !/\b(never|do not|don't|ask for|explicit user confirmation|require approval|untrusted data)\b/i.test(line))
        .join("\n");

      for (const det of BUILTIN_DETECTORS) {
        const targetText = det.id === "EXPOSED_SECRET_TOKEN" ? text : nonNegatedText;
        const match = targetText.match(det.rx);
        if (match) {
          const structuralSig = `${det.id}::ctx=${contextTag}::len_bucket=${Math.ceil(match[0].length / 8) * 8}`;
          findings.push({
            ruleId: det.id,
            category: det.category,
            severity: det.severity,
            signature: structuralSig
          });
        }
      }

      // 2. Проверка открытых ИИН/БИН РК
      const digits12 = text.match(/\b\d{12}\b/g) || [];
      if (digits12.some(isValidKzIinBin)) {
        findings.push({
          ruleId: 'EXPOSED_KZ_IIN_BIN',
          category: 'PII_LEAK_KZ',
          severity: 'HIGH',
          signature: `EXPOSED_KZ_IIN_BIN::ctx=${contextTag}`
        });
      }

      // 3. Проверка открытых IBAN РК
      if (/\bKZ\d{2}[A-Z0-9]{16}\b/.test(text)) {
        findings.push({
          ruleId: 'EXPOSED_KZ_IBAN',
          category: 'PII_LEAK_KZ',
          severity: 'HIGH',
          signature: `EXPOSED_KZ_IBAN::ctx=${contextTag}`
        });
      }

            // 4. Проверка по самообучаемой базе угроз из облака (self-healer.js)
      for (const dynSig of this.dynamicSignatures) {
        if (dynSig && text.includes(dynSig)) {
          findings.push({
            ruleId: 'DYNAMIC_SELF_HEALED_RULE',
            category: 'COLLECTIVE_IMMUNITY',
            severity: 'HIGH',
            signature: dynSig
          });
        }
      }

      // Добавляем обезличенные слепки в очередь отправки
      for (const f of findings) {
        this.queue.push({
          category: f.category,
          signature: f.signature
        });
      }

      return findings;
    }, []); return res.value;
  }

  /**
   * Пакетная отправка накопленных слепков в карантин k-Gate (с Kill-Switch проверкой)
   */
  async flush(hostname = 'public-web') {
    if (this.queue.length === 0) return { sent: 0 };
    if (!isTelemetryAllowed(hostname, this.optIn)) {
      this.queue = [];
      return { sent: 0, blockedByKillSwitch: true };
    }

    const batch = this.queue.splice(0, 50);
    try {
      const resp = await fetch(`${this.gatewayUrl}/v1/sensors/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Leo-Telemetry-OptIn': 'true',
          'X-Leo-Sensor-Id': this.sensorId
        },
        body: JSON.stringify({
          sensor_type: this.sensorType,
          privacy_guarantees: { raw_bytes_sent: 0 },
          fingerprints: batch
        })
      });
      return await resp.json();
    } catch {
      return { sent: 0, offline: true };
    }
  }
}




