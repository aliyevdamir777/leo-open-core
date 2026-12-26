// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-LeoCore-Commercial

/**
 * Модуль IAST / DAST-анализа DOM, скриптов, хранилищ (localStorage/sessionStorage) и UI-рисков
 */
export function runIastDomAudit({ html = '', storageSnapshot = {}, url = 'https://example.kz' } = {}) {
  const findings = [];
  const src = String(html || '');

  // 1. Опасные приёмники DOM XSS (sinks)
  const xssSinkRegex = /\.(innerHTML|outerHTML|insertAdjacentHTML)\s*=|\beval\s*\(|new\s+Function\s*\(/g;
  const xssMatches = src.match(xssSinkRegex) || [];
  if (xssMatches.length > 0) {
    findings.push({
      ruleId: 'DOM_XSS',
      cwe: 'CWE-79',
      severity: 'error',
      count: xssMatches.length,
      message: `Обнаружены потенциально небезопасные DOM XSS стоки (${[...new Set(xssMatches)].join(', ')})`
    });
  }

  // 2. Векторы Prototype Pollution
  const protoRegex = /(__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]|Object\.prototype\s*\.)/g;
  const protoMatches = src.match(protoRegex) || [];
  if (protoMatches.length > 0) {
    findings.push({
      ruleId: 'PROTOTYPE_POLLUTED',
      cwe: 'CWE-1321',
      severity: 'error',
      count: protoMatches.length,
      message: 'Обнаружено обращение к прототипам объектов (риск Prototype Pollution)'
    });
  }

  // 3. Аудит хранилищ (localStorage / sessionStorage) и inline-кода на утечки ПДн и токенов
  const storageText = JSON.stringify(storageSnapshot || {});
  const combinedText = src + '\n' + storageText;
  const secretOrPiiRegex = /(sk_live_[a-zA-Z0-9]{10,}|ghp_[a-zA-Z0-9]{20,}|eyJ[a-zA-Z0-9_-]{15,}\.[a-zA-Z0-9_-]{15,}|\b\d{12}\b)/g;
  const leakMatches = combinedText.match(secretOrPiiRegex) || [];
  if (leakMatches.length > 0) {
    findings.push({
      ruleId: 'PII_LEAK_STORAGE',
      cwe: 'CWE-312',
      severity: 'error',
      count: leakMatches.length,
      message: 'Обнаружены открытые токены, JWT или 12-значные ИИН/БИН в DOM или Web Storage'
    });
  }

  // 4. Ссылки target="_blank" без защиты rel="noopener noreferrer" (Reverse Tabnabbing)
  const blankLinks = src.match(/<a\b[^>]*target\s*=\s*["']_blank["'][^>]*>/gi) || [];
  const unsafeBlankLinks = blankLinks.filter((tag) => !/rel\s*=\s*["'][^"']*noopener[^"']*["']/i.test(tag));
  if (unsafeBlankLinks.length > 0) {
    findings.push({
      ruleId: 'TABNABBING_UNSAFE_BLANK',
      cwe: 'CWE-1022',
      severity: 'warning',
      count: unsafeBlankLinks.length,
      message: `Ссылки с target="_blank" без rel="noopener noreferrer" (${unsafeBlankLinks.length} шт.)`
    });
  }

  // 5. Агентский UX-аудит: кнопки без доступного имени (aria-label / текст) или без HITL
  const buttons = src.match(/<button\b[^>]*>[\s\S]*?<\/button>/gi) || [];
  const unlabeledButtons = buttons.filter((btn) => {
    const hasAria = /aria-label\s*=\s*["'][^"']+["']/i.test(btn);
    const innerText = btn.replace(/<[^>]+>/g, '').trim();
    return !hasAria && innerText.length === 0;
  });
  if (unlabeledButtons.length > 0) {
    findings.push({
      ruleId: 'AGENT_UX_UNLABELED_BUTTON',
      cwe: 'CWE-1059',
      severity: 'note',
      count: unlabeledButtons.length,
      message: `Кнопки без текста и aria-label — ИИ-агент не сможет корректно определить их назначение`
    });
  }

  const penalty = findings.reduce((acc, f) => acc + (f.severity === 'error' ? 25 : f.severity === 'warning' ? 10 : 5), 0);
  const score = Math.max(0, 100 - penalty);

  return {
    url,
    score,
    findings,
    findingCodes: findings.map((f) => f.ruleId)
  };
}

/**
 * Пассивный аудит страницы с автогенерацией стартового файла политики leo-policy.json
 */
export function runPassiveAudit({ html = '', url = 'https://example.kz' } = {}) {
  const iast = runIastDomAudit({ html, url });
  let domain = 'example.kz';
  try {
    domain = new URL(url).hostname || domain;
  } catch (_) {}

  const rules = [
    {
      id: 'rule-payment-submit',
      selector: "button[type='submit'], [data-leo-hitl='required']",
      triggerOn: ['untrusted_click', 'agent_detected'],
      promptTitle: 'Подтверждение действия',
      promptMessage: 'ИИ-агент пытается выполнить критическое действие. Подтвердите вручную.'
    }
  ];

  // Если найдены кнопки с опасными классами/именами — добавляем точечный селектор в политику
  if (/pay|checkout|transfer|оплат|перевод/i.test(html)) {
    rules.push({
      id: 'rule-detected-financial-cta',
      selector: "button[class*='pay'], button[class*='checkout'], [data-action*='transfer']",
      triggerOn: ['untrusted_click', 'agent_detected'],
      promptTitle: 'Подтверждение финансовой операции',
      promptMessage: 'Подтвердите перевод или оплату вручную.'
    });
  }

  const draftPolicy = {
    $schema: 'https://leocore.kz',
    version: '1.0.0',
    meta: {
      domain,
      mode: 'monitor',
      generatedBy: 'Ghost-QA Passive Auditor'
    },
    runtimeHardening: {
      freezePrototypes: true,
      blockUntrustedEvents: true,
      stripHiddenPromptInjections: {
        enabled: true,
        minContrastRatio: 2.5,
        removeZeroWidthChars: true,
        blockAriaHiddenPayloads: true
      }
    },
    dlp: {
      enabled: true,
      jurisdictions: ['KZ', 'RU', 'IBAN'],
      action: 'mask_for_agents',
      maskPattern: '***MASKED***'
    },
    hitl: {
      enabled: true,
      minReadDelayMs: 450,
      requireTopLayer: true,
      rules
    },
    ciAudit: {
      failBuildOn: ['DOM_XSS', 'PII_LEAK_STORAGE', 'HITL_BYPASSED', 'PROTOTYPE_POLLUTED'],
      expectedScoreMin: 90
    }
  };

  return {
    audit: iast,
    draftPolicy
  };
}

/**
 * Генерация отчёта в отраслевом стандарте SARIF v2.1.0 (для GitHub Code Scanning / GitLab / Jira)
 */
export function generateSarifReport(findings = [], targetUri = 'index.html') {
  const rulesMap = new Map();
  const results = [];

  for (const f of findings) {
    const id = f.ruleId || f.code || 'LEO_SECURITY_ISSUE';
    if (!rulesMap.has(id)) {
      rulesMap.set(id, {
        id,
        shortDescription: { text: f.message || f.detail || id },
        properties: { tags: ['security', 'ai-guardrails', f.cwe || 'OWASP-LLM'] }
      });
    }
    results.push({
      ruleId: id,
      level: f.severity === 'warning' ? 'warning' : 'error',
      message: { text: f.message || f.detail || id },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: targetUri }
          }
        }
      ]
    });
  }

  return {
    $schema: 'https://githubusercontent.com',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Leo Ghost-QA IAST & Chaos Auditor',
            version: '1.1.0',
            informationUri: 'https://leocore.kz',
            rules: Array.from(rulesMap.values())
          }
        },
        results
      }
    ]
  };
}