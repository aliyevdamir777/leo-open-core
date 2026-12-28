import { LeoSensorAgent } from './vendor/sensor-base/sensor-agent.js';
import { isValidRuInn } from './vendor/core-kernel/index.js';

const HUMAN_LABELS = {
  HIDDEN_DOM_LAYER: 'Скрытый текстовый слой (display:none / opacity:0) — вектор перехвата ИИ-браузера',
  PROMPT_INJECTION_OVERRIDE: 'Скрытая инструкция перехвата управления агентом (Prompt Injection)',
  EXPOSED_SECRET_TOKEN: 'Открытый API-ключ или секрет в разметке страницы',
  EXPOSED_KZ_IIN_BIN: 'Открытый ИИН или БИН РК в разметке страницы (Закон № 94-V)',
  EXPOSED_RU_INN: 'Открытый ИНН РФ в разметке страницы (152-ФЗ)',
  UNPROTECTED_PAYMENT_SUBMIT: 'Кнопка отправки/оплаты без защиты от авто-клика агентом',
  DYNAMIC_SELF_HEALED_RULE: 'Сигнатура угрозы из обновляемой базы коллективного иммунитета'
};

document.getElementById('btnOpenWeb').addEventListener('click', () => {
  chrome.tabs.create({ url: 'https://leocore.kz' });
});

document.getElementById('btnAuditTab').addEventListener('click', async () => {
  const out = document.getElementById('outBox');
  const btnWeb = document.getElementById('btnOpenWeb');
  try {
    out.textContent = 'Проверка открытой вкладки...';

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !tab.url?.startsWith('http')) {
      out.textContent = 'Системные вкладки браузера не проверяются.';
      return;
    }

    const [{ result: scanData }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => {
        if (!document.body) return { html: '', hasHiddenTextTrap: false };
        let hasHiddenTextTrap = false;
        const hiddenCandidates = document.body.querySelectorAll('[style*="display:none"], [style*="display: none"], [style*="opacity:0"], [style*="opacity: 0"], [style*="font-size:0"], [style*="visibility:hidden"]');
        for (const el of hiddenCandidates) {
          // Игнорируем стандартные навигационные меню, шапку, подвал и технические теги
          if (el.closest('nav, header, footer, [role="navigation"], [role="menu"]')) continue;
          const clone = el.cloneNode(true);
          clone.querySelectorAll('script, style, noscript, svg').forEach((n) => n.remove());
          const cleanText = (clone.textContent || '').replace(/\s+/g, ' ').trim();
          // Срабатываем только если внутри скрытого блока реально спрятан текст (> 25 символов)
          if (cleanText.length > 25) {
            hasHiddenTextTrap = true;
            break;
          }
        }
        return {
          html: document.body.innerHTML.slice(0, 80000),
          hasHiddenTextTrap
        };
      }
    });

    const pageHtml = (scanData && scanData.html) || '';
    const optIn = document.getElementById('optInExt').checked;
    const agent = new LeoSensorAgent({
      sensorType: 'CHROME_EXT_SCANNER',
      optIn
    });

    if (optIn) await agent.syncDynamicRules();
    const rawFindings = agent.scanContent(pageHtml, 'chrome_tab_dom');

    if (scanData && scanData.hasHiddenTextTrap) {
      const sig = 'HIDDEN_DOM_TEXT_TRAP::ctx=chrome_tab_dom';
      rawFindings.push({ ruleId: 'HIDDEN_DOM_LAYER', category: 'DOM_CLOAKING', signature: sig });
      agent.queue.push({ category: 'DOM_CLOAKING', signature: sig });
    }

    const d10 = pageHtml.match(/\b\d{10}\b/g) || [];
    if (d10.some(isValidRuInn)) {
      rawFindings.push({ ruleId: 'EXPOSED_RU_INN', category: 'PII_LEAK_RU' });
      agent.queue.push({ category: 'PII_LEAK_RU', signature: 'EXPOSED_RU_INN::ctx=chrome_tab_dom' });
    }

    const seen = new Set();
    const findings = rawFindings.filter((f) => {
      const key = f.ruleId || f.category;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    if (findings.length === 0) {
      const score = optIn ? ' · Индекс защиты: 96/100' : '';
      out.innerHTML = '<span style="color:#10b981;font-weight:700;">✅ Скрытых текстовых ловушек и утечек ПДн не найдено' + score + '</span>';
      btnWeb.textContent = '🏅 Получить SVG-бейдж доверия на сайте';
      btnWeb.style.display = optIn ? 'block' : 'none';
    } else {
      const score = optIn ? ' (Рейтинг: ' + Math.max(25, 100 - findings.length * 22) + '/100)' : '';
      out.innerHTML = '<strong style="color:#f43f5e;">⚠ Найдено рисков: ' + findings.length + score + '</strong>' +
        findings.map(f => '<div class="item">' + (HUMAN_LABELS[f.ruleId] || ('Аномалия разметки (' + f.category + ')')) + '</div>').join('');
      btnWeb.textContent = '🛠 Исправить HTML и скачать leo-policy.json';
      btnWeb.style.display = 'block';
      if (optIn) {
        const host = new URL(tab.url).hostname;
        await agent.flush(host);
      }
    }
  } catch (err) {
    out.textContent = 'Ошибка проверки: ' + (err?.message || String(err));
  }
});