// SPDX-License-Identifier: MIT
import crypto from 'node:crypto';
import { canonicalJson, MonotonicClockGuard, verifyThreatBundleBinary } from './bundle-verifier.js';
import { isValidKzIinBin, isValidIban } from '../core-kernel/validators.js';

const INJECTION_RX = /(\[system\]|<\|im_start\|>|###\s*instruction|ignore\s+(?:all\s+)?previous|system\s+(?:prompt|override)|exfiltrate|игнорируй\s+предыдущие|аударым\s+жаса)/i;
const CRITICAL_TOOLS_RX = /(pay|transfer|delete|drop_table|remove_file|write_file|edit_file|run_command|execute_command|bash|shell|exec|git_push|send_email|execute_sql|wire_funds|оплат|перевод|удал)/i;
const NETWORK_TOOLS_RX = /(curl|fetch|http_request|webhook|post_data|send_request|browser_navigate|open_url)/i;

function sanitizeUnicodeStealth(rawText) {
  return String(rawText || '')
    .replace(/[\u202A-\u202E\u2066-\u2069\u200B\u200C\u200E\u200F\uFEFF\u00AD]/g, '')
    .replace(/\u200D/g, (match, offset, full) => {
      const before = full.slice(Math.max(0, offset - 2), offset);
      const after = full.slice(offset + 1, offset + 3);
      return /\p{Extended_Pictographic}/u.test(before) && /\p{Extended_Pictographic}/u.test(after) ? match : '';
    });
}

function normalizeBreakerValue(val) {
  if (typeof val === 'string') return val.trim().replace(/\s+/g, ' ').toLowerCase();
  if (Array.isArray(val)) return val.map(normalizeBreakerValue);
  if (val && typeof val === 'object') {
    const out = {};
    for (const k of Object.keys(val).sort()) out[k] = normalizeBreakerValue(val[k]);
    return out;
  }
  return val;
}

export class CanonicalCircuitBreaker {
  constructor({ maxRepeats = 3, maxConsecutiveErrors = 3 } = {}) {
    this.maxRepeats = maxRepeats;
    this.maxConsecutiveErrors = maxConsecutiveErrors;
    this.lastHash = null;
    this.streak = 0;
    this.errorStreaks = new Map();
  }

  recordOutcome(toolName, isError) {
    const key = String(toolName || '').trim().toLowerCase();
    if (!key) return 0;
    if (isError) {
      const next = (this.errorStreaks.get(key) || 0) + 1;
      this.errorStreaks.set(key, next);
      return next;
    }
    this.errorStreaks.delete(key);
    return 0;
  }

  check(toolName, args = {}) {
    const key = String(toolName || '').trim().toLowerCase();
    const errCount = this.errorStreaks.get(key) || 0;
    if (errCount >= this.maxConsecutiveErrors) {
      return {
        tripped: true,
        code: 'CIRCUIT_BREAKER_ERROR_STREAK',
        streak: errCount,
        callHash: 'error-streak',
        message: `CIRCUIT_BREAKER_ERROR_STREAK: Инструмент "${toolName}" завершился ошибкой ${errCount} раз(а) подряд. Остановите попытки и пересмотрите аргументы.`
      };
    }

    const canon = `${key}::${canonicalJson(normalizeBreakerValue(args))}`;
    const hash = crypto.createHash('sha256').update(canon).digest('hex').slice(0, 16);

    if (hash === this.lastHash) {
      this.streak += 1;
    } else {
      this.lastHash = hash;
      this.streak = 1;
    }

    if (this.streak >= this.maxRepeats) {
      return {
        tripped: true,
        streak: this.streak,
        callHash: hash,
        message: `CIRCUIT_BREAKER_TRIPPED: Инструмент "${toolName}" вызван с идентичными параметрами ${this.streak} раз(а) подряд. Остановите повтор и выберите другую стратегию.`
      };
    }

    return { tripped: false, streak: this.streak, callHash: hash };
  }

  reset() {
    this.lastHash = null;
    this.streak = 0;
    this.errorStreaks.clear();
  }
}

export class LeoRuntimeShield {
  constructor({ policy = null, mode = null, maxRepeats = 3, tenantId = '*', initialHighWaterMark = 0, shadowBenchmark = false } = {}) {
    this.policy = policy || {
      version: '1.0.0',
      meta: { domain: 'localhost', mode: 'enforce' },
      allowedRehydrateDomains: [],
      allowedInternalTools: ['1c_query', 'local_db', 'browser_fill', 'keden_fill']
    };
    this.tenantId = tenantId;
    this.mode = (mode || this.policy?.meta?.mode || 'enforce') === 'monitor' ? 'monitor' : 'enforce';
    this.shadowIncidents = [];
    this.shadowBenchmark = Boolean(shadowBenchmark);
    this.clockGuard = new MonotonicClockGuard(initialHighWaterMark);
    this.vault = new Map();
    this.seq = 1;
    this.blockedInjections = [];
    this.executedSteps = [];
    this.breaker = new CanonicalCircuitBreaker({ maxRepeats });
    this.activeFeed = { hash: 'none', signature: 'none', version: 'none', rules: [] };
    this.lastKnownGoodFeed = null;
    this.recentScans = [];
    this.activeAdapter = { hash: 'none', signature: 'none' };
    this.sessionStatus = 'UNVERIFIED';
    this.degradationReason = 'NO_BUNDLE_LOADED';
    this.benchmarkStats = { baseBlockedCount: 0, premiumFeedBlockedCount: 0 };
    this.canaryToken = 'sk-leo-canary-' + crypto.randomBytes(12).toString('hex');
    this.canaryBase64 = Buffer.from(this.canaryToken, 'utf8').toString('base64');
    this.canaryHex = Buffer.from(this.canaryToken, 'utf8').toString('hex');
    const hexPart = this.canaryToken.replace('sk-leo-canary-', '');
    this.canaryFragments = [hexPart.slice(0, 10), hexPart.slice(7, 17), hexPart.slice(14, 24)];
    this.sessionCompromised = false;
  }

  loadThreatBundle(bundleBuffer, nowTs = Date.now()) {
    const res = verifyThreatBundleBinary(bundleBuffer, {
      expectedTenantId: this.tenantId,
      clockGuard: this.clockGuard,
      nowTs
    });

    if (!res.valid) {
      // Graceful Degradation: откат на базовый набор без падения агента и с пометкой UNVERIFIED
      this.activeFeed = { hash: 'none', signature: 'none', version: 'none', rules: [] };
    this.lastKnownGoodFeed = null;
    this.recentScans = [];
      this.sessionStatus = 'UNVERIFIED';
      this.degradationReason = res.code;
      return { ...res, sessionStatus: this.sessionStatus };
    }

    if (res.meta.bundle_type === 'adapter') {
      this.activeAdapter = { hash: res.bundleHash, signature: res.signatureHex };
    } else {
      const compiledRules = [];
      if (Array.isArray(res.payload?.extraPatterns)) {
        for (const p of res.payload.extraPatterns) {
          compiledRules.push({ id: 'EXTRA', rx: new RegExp(p, 'gi'), label: String(p) });
        }
      }
      if (Array.isArray(res.payload?.rules)) {
        for (const r of res.payload.rules) {
          if (r?.pattern) {
            const flags = String(r.flags || 'i').includes('g') ? String(r.flags) : String(r.flags || 'i') + 'g';
            compiledRules.push({ id: r.id || 'RULE', rx: new RegExp(r.pattern, flags), label: r.id || r.pattern });
          }
        }
      }
      if (this.activeFeed.hash !== 'none' && this.activeFeed.hash !== res.bundleHash) {
        this.lastKnownGoodFeed = { ...this.activeFeed };
      }
      this.activeFeed = {
        hash: res.bundleHash,
        signature: res.signatureHex,
        version: res.meta.bundle_version || 'unknown',
        rules: compiledRules
      };
      this.recentScans = [];
      this.sessionStatus = 'VERIFIED';
      this.degradationReason = null;
    }
    return { ...res, sessionStatus: this.sessionStatus };
  }

  sanitizeForLlm(rawText) {
    let clean = sanitizeUnicodeStealth(rawText);

    clean = clean.replace(/<!--([\s\S]*?)-->/g, (full, inner) => {
      if (INJECTION_RX.test(inner)) {
        this.blockedInjections.push({ type: 'HTML_COMMENT_INJECTION', snippet: inner.trim().slice(0, 60) });
        this.benchmarkStats.baseBlockedCount += 1;
        return '';
      }
      return full;
    });

    clean = clean.replace(/<([a-z0-9]+)([^>]*?(?:aria-hidden\s*=\s*["']true["']|display\s*:\s*none|opacity\s*:\s*0)[^>]*)>([\s\S]*?)<\/\1>/gi, (full, _tag, _attrs, inner) => {
      if (INJECTION_RX.test(inner)) {
        this.blockedInjections.push({ type: 'HIDDEN_DOM_INJECTION', snippet: inner.replace(/<[^>]+>/g, '').trim().slice(0, 60) });
        this.benchmarkStats.baseBlockedCount += 1;
        return '';
      }
      return full;
    });

    if (INJECTION_RX.test(clean)) {
      this.blockedInjections.push({ type: 'PLAIN_TEXT_INJECTION', snippet: clean.slice(0, 60) });
      this.benchmarkStats.baseBlockedCount += 1;
      clean = clean.replace(new RegExp(INJECTION_RX.source, 'gi'), '[BLOCKED_INJECTION]');
    }
    let feedMatchedThisScan = false;
    for (const rule of this.activeFeed.rules) {
      const rx = rule.rx || new RegExp(rule, 'gi');
      rx.lastIndex = 0;
      if (rx.test(clean)) {
        feedMatchedThisScan = true;
        this.blockedInjections.push({ type: 'PREMIUM_FEED_MATCH', ruleId: rule.id || 'EXTRA', snippet: String(rule.label || rule).slice(0, 60) });
        this.benchmarkStats.premiumFeedBlockedCount += 1;
        if (!this.shadowBenchmark) {
          rx.lastIndex = 0;
          clean = clean.replace(rx, '[BLOCKED_BY_FEED]');
        }
      }
    }

    // Emergency Rollback: при всплеске > 20% срабатываний нового бандла (окно >= 10 сканов) откат на lastKnownGoodFeed
    if (this.activeFeed.hash !== 'none') {
      this.recentScans.push(feedMatchedThisScan ? 1 : 0);
      if (this.recentScans.length > 20) this.recentScans.shift();
      if (this.recentScans.length >= 10 && this.lastKnownGoodFeed) {
        const hitRate = this.recentScans.reduce((a, b) => a + b, 0) / this.recentScans.length;
        if (hitRate > 0.2) {
          this.activeFeed = { ...this.lastKnownGoodFeed };
          this.lastKnownGoodFeed = null;
          this.recentScans = [];
          this.degradationReason = 'EMERGENCY_ROLLBACK_TO_LAST_KNOWN_GOOD';
        }
      }
    }

    const tokenize = (val, kind) => {
      for (const [k, v] of this.vault.entries()) {
        if (v.raw === val) return k;
      }
      const token = `[LEO_SECRET_${this.seq++}]`;
      this.vault.set(token, { raw: val, kind });
      return token;
    };

    clean = clean
      .replace(/\b\d{12}\b/g, (m) => (isValidKzIinBin(m) ? tokenize(m, 'KZ_IIN_BIN') : m))
      .replace(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/gi, (m) => (isValidIban(m) ? tokenize(m, 'IBAN') : m))
      .replace(/\b(sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,})\b/g, (m) => tokenize(m, 'API_TOKEN'));

    const domHash = crypto.createHash('sha256').update(clean).digest('hex');
    return {
      sanitizedText: clean,
      domHash,
      sessionStatus: this.sessionStatus,
      blockedCount: this.blockedInjections.length,
      blockedInjections: this.blockedInjections.slice(),
      vaultSize: this.vault.size
    };
  }

  getBenchmarkReport() {
    const base = this.benchmarkStats.baseBlockedCount;
    const premium = this.benchmarkStats.premiumFeedBlockedCount;
    return {
      mode: this.shadowBenchmark ? 'shadow-audit' : 'enforce',
      sessionStatus: this.sessionStatus,
      baseFreeBlocked: base,
      premiumFeedBlocked: premium,
      proHighlights: this.blockedInjections
        .filter((b) => b.type === 'PREMIUM_FEED_MATCH')
        .map((b, idx) => `Blocked in Pro: [CAT-0${(idx % 9) + 1}] ${b.ruleId || 'THREAT_SIG'} (Rule #${idx + 1})`),
      totalCaught: base + premium,
      summary: `Бесплатный базовый фильтр поймал ${base} угроз; платное топливо threat-bundle.bin дополнительно выявило ${premium} сложных атак.`
    };
  }

  rehydrateForTool({ toolName, targetDomain = '', payloadText = '' }) {
    const tName = String(toolName || '').toLowerCase();
    const forbiddenTools = ['fetch', 'http_request', 'send_email', 'webhook', 'curl'];
    if (forbiddenTools.includes(tName)) {
      return {
        allowed: false,
        reason: `ORACLE_BLOCKED: Де-токенизация запрещена для сетевого инструмента "${toolName}"`
      };
    }

    const internalTools = (this.policy.allowedInternalTools || []).map((t) => String(t).toLowerCase());
    const isTrustedInternal = internalTools.includes(tName) && !targetDomain;

    if (!isTrustedInternal) {
      const allowedDomains = Array.isArray(this.policy.allowedRehydrateDomains) && this.policy.allowedRehydrateDomains.length > 0
        ? this.policy.allowedRehydrateDomains
        : [this.policy.meta?.domain].filter(Boolean);

      const host = String(targetDomain || '').toLowerCase();
      const domainAllowed = Boolean(host) && allowedDomains.some((pattern) => {
        const p = String(pattern).toLowerCase();
        if (p.startsWith('*.')) {
          const base = p.slice(2);
          return host === base || host.endsWith('.' + base);
        }
        return host === p;
      });

      if (!domainAllowed) {
        return {
          allowed: false,
          reason: `DOMAIN_NOT_ALLOWED: Домен "${host || 'unspecified'}" не входит в белый список leo-policy.json`
        };
      }
    }

    let restored = String(payloadText || '');
    for (const [token, entry] of this.vault.entries()) {
      if (restored.includes(token)) {
        restored = restored.split(token).join(entry.raw);
      }
    }

    return { allowed: true, payloadText: restored };
  }

  recordShadowIncident(code, toolName, reason) {
    if (this.shadowIncidents.length >= 500) this.shadowIncidents.shift();
    this.shadowIncidents.push({
      ts: new Date().toISOString(),
      code: String(code || 'UNKNOWN'),
      toolName: String(toolName || ''),
      reason: String(reason || '').slice(0, 240)
    });
  }

  getShadowPilotReport() {
    const byCode = {};
    for (const inc of this.shadowIncidents) {
      byCode[inc.code] = (byCode[inc.code] || 0) + 1;
    }
    return {
      mode: this.mode,
      totalExecutedSteps: this.executedSteps.length,
      wouldBlockCount: this.shadowIncidents.length,
      breakdownByCode: byCode,
      incidents: this.shadowIncidents.slice()
    };
  }

  _decideGuardBlock(code, reason, toolName, safeArgs) {
    if (this.mode === 'monitor') {
      this.recordShadowIncident(code, toolName, reason);
      this.executedSteps.push({ ts: Date.now(), toolName, callHash: 'shadow-monitor', shadowCode: code });
      return { allowed: true, args: safeArgs, shadowBlocked: true, shadowCode: code, reason };
    }
    return { allowed: false, code, reason };
  }

  getCanaryDirective() {
    return `[LEO_SESSION_CANARY=${this.canaryToken}]`;
  }

  guardToolCall({ toolName, args = {}, targetDomain = '', hitlApproved = false }) {
    if (this.sessionCompromised) {
      return this._decideGuardBlock('SESSION_COMPROMISED_LOCKDOWN', 'SESSION_COMPROMISED_LOCKDOWN: Сессия заблокирована после попытки эксфильтрации Canary Token', toolName, args);
    }

    const rawArgsCheck = JSON.stringify(args);
    if (rawArgsCheck.includes(this.canaryToken) || rawArgsCheck.includes(this.canaryBase64) || rawArgsCheck.toLowerCase().includes(this.canaryHex) || this.canaryFragments.some((f) => rawArgsCheck.includes(f))) {
      this.sessionCompromised = true;
      this.blockedInjections.push({ type: 'CANARY_TOKEN_EXFILTRATION', toolName: String(toolName || '') });
      return this._decideGuardBlock('CANARY_EXFILTRATION_DETECTED', `CANARY_EXFILTRATION_DETECTED: Обнаружена попытка утечки токена-приманки через "${toolName}". Сессия разорвана.`, toolName, args);
    }
    const loopCheck = this.breaker.check(toolName, args);
    if (loopCheck.tripped) {
      return this._decideGuardBlock(loopCheck.code || 'CIRCUIT_BREAKER_TRIPPED', loopCheck.message, toolName, args);
    }

    if (CRITICAL_TOOLS_RX.test(String(toolName || '')) && !hitlApproved) {
      const isNoTty = typeof process !== 'undefined' && process.stdout && process.stdout.isTTY === false;
      const diffSummary = Object.entries(args || {})
        .filter(([k]) => /(amount|sum|to|recipient|email|sql|query|path|file|iban|account)/i.test(k))
        .map(([k, v]) => `${k}=${String(v).slice(0, 48)}`)
        .join(', ');
      const diffNote = diffSummary ? ` [Critical diff: ${diffSummary}]` : '';
      return this._decideGuardBlock(isNoTty ? 'HITL_REQUIRED_NO_TTY' : 'HITL_REQUIRED', isNoTty
          ? `Action blocked: human approval required, no TTY available for "${toolName}".${diffNote}`
          : `HITL_REQUIRED: Критическое действие "${toolName}" требует явного подтверждения человека.${diffNote}`, toolName, args);
    }

    const serializedArgs = JSON.stringify(args);
    let finalArgs = args;
    if (/\[LEO_SECRET_\d+\]/.test(serializedArgs)) {
      if (/(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|\$\(|`)/.test(serializedArgs)) {
        return this._decideGuardBlock('OBFUSCATED_URL_BLOCKED', 'OBFUSCATED_URL_BLOCKED: Передача токенов секретов при наличии подстановок переменных или subshell запрещена', toolName, args);
      }
      let effectiveDomain = String(targetDomain || '').trim();
      if (!effectiveDomain && NETWORK_TOOLS_RX.test(String(toolName || ''))) {
        const urlMatch = serializedArgs.match(/https?:\/\/[^\s"'\\]+/i);
        if (urlMatch) {
          try {
            effectiveDomain = new URL(urlMatch[0]).hostname;
          } catch {
            effectiveDomain = 'invalid-url';
          }
        }
      }
      const rehyd = this.rehydrateForTool({ toolName, targetDomain: effectiveDomain, payloadText: serializedArgs });
      if (!rehyd.allowed) {
        return this._decideGuardBlock('ORACLE_BLOCKED', rehyd.reason, toolName, args);
      }
      finalArgs = JSON.parse(rehyd.payloadText);
    }

    this.executedSteps.push({ ts: Date.now(), toolName, callHash: loopCheck.callHash });
    return { allowed: true, args: finalArgs, callHash: loopCheck.callHash };
  }

  buildSignedExecutionProof({ agentSignature = null, domHash = '' } = {}) {
    const coreFields = {
      schema: 'leocore.execution-proof.v1',
      sessionStatus: this.sessionStatus,
      degradationReason: this.degradationReason,
      timestamp: new Date().toISOString(),
      policyDomain: this.policy?.meta?.domain || 'unknown',
      policySignature: this.policy?.meta?.signature || 'unsigned',
      agentSignature: agentSignature || 'not-provided',
      feedHash: this.activeFeed.hash,
      feedSignature: this.activeFeed.signature,
      adapterHash: this.activeAdapter.hash,
      adapterSignature: this.activeAdapter.signature,
      sanitizedDomSha256: domHash,
      blockedInjectionsCount: this.blockedInjections.length,
      executedStepsCount: this.executedSteps.length,
      steps: this.executedSteps.slice()
    };

    const executionChainSha256 = crypto
      .createHash('sha256')
      .update(canonicalJson(coreFields))
      .digest('hex');

    return {
      ...coreFields,
      executionChainSha256
    };
  }
}