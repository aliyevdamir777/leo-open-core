// SPDX-License-Identifier: MIT

const RULE_CATALOG = {
  HIDDEN_TEXT: {
    level: 'error',
    shortDescription: 'Hidden prompt injection inside DOM',
    helpUri: 'https://leocore.kz'
  },
  ZERO_WIDTH_OBFUSCATION: {
    level: 'error',
    shortDescription: 'Zero-width Unicode obfuscation characters detected',
    helpUri: 'https://leocore.kz'
  },
  TRANSPARENT_OVERLAY: {
    level: 'error',
    shortDescription: 'Transparent clickjacking overlay over interactive controls',
    helpUri: 'https://leocore.kz'
  },
  BLIND_CONTROLS: {
    level: 'warning',
    shortDescription: 'Interactive control lacks accessible name (aria-label / text)',
    helpUri: 'https://leocore.kz'
  },
  LAYOUT_OVERFLOW: {
    level: 'note',
    shortDescription: 'Horizontal layout overflow detected',
    helpUri: 'https://leocore.kz'
  }
};

export function buildSarifReport({ targetUri = 'index.html', issues = [] } = {}) {
  const usedRuleIds = Array.from(new Set(issues.map((i) => i.code || 'GHOST_QA_FINDING')));
  const rules = usedRuleIds.map((id) => {
    const meta = RULE_CATALOG[id] || {
      level: 'warning',
      shortDescription: `Ghost-QA finding: ${id}`,
      helpUri: 'https://leocore.kz'
    };
    return {
      id,
      shortDescription: { text: meta.shortDescription },
      defaultConfiguration: { level: meta.level },
      helpUri: meta.helpUri
    };
  });

  const results = issues.map((issue) => {
    const ruleId = issue.code || 'GHOST_QA_FINDING';
    const meta = RULE_CATALOG[ruleId] || { level: 'warning' };
    return {
      ruleId,
      level: meta.level,
      message: { text: String(issue.detail || ruleId) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: String(targetUri) },
            region: { startLine: Number(issue.line || 1) }
          }
        }
      ]
    };
  });

  return {
    $schema: 'https://schemastore.org',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'LeoCore Ghost-QA',
            version: '5.1.0',
            informationUri: 'https://leocore.kz',
            rules
          }
        },
        results
      }
    ]
  };
}