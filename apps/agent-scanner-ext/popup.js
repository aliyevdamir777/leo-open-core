import { LeoSensorAgent } from './vendor/sensor-base/sensor-agent.js';
import { isValidRuInn } from './vendor/core-kernel/index.js';

const HUMAN_LABELS = {
  HIDDEN_DOM_LAYER: 'Скрытый слой (display:none / opacity:0) — риск перехвата ИИ-браузера',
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

    const [{ result: pageHtml }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => document.body ? document.body.innerHTML.slice(0, 80000) : ''
    });

    const optIn = document.getElementById('optInExt').checked;
    const agent = new LeoSensorAgent({
      sensorType: 'CHROME_EXT_SCANNER',
      optIn
    });

    if (optIn) await agent.syncDynamicRules();
    const rawFindings = agent.scanContent(pageHtml || '', 'chrome_tab_dom');

    if (/(display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0)/i.test(pageHtml || '')) {
      const sig = 'HIDDEN_DOM_LAYER_DETECTED::ctx=chrome_tab_dom';
      rawFindings.push({ ruleId: 'HIDDEN_DOM_LAYER', category: 'DOM_CLOAKING', signature: sig });
      agent.queue.push({ category: 'DOM_CLOAKING', signature: sig });
    }

    const d10 = (pageHtml || '').match(/\b\d{10}\b/g) || [];
    if (d10.some(isValidRuInn)) {
      rawFindings.push({ ruleId: 'EXPOSED_RU_INN', category: 'PII_LEAK_RU' });
      agent.queue.push({ category: 'PII_LEAK_RU', signature: 'EXPOSED_RU_INN::ctx=chrome_tab_dom' });
    }

    // Дедупликация находок по ruleId для чистого отображения
    const seen = new Set();
    const findings = rawFindings.filter((f) => {
      const key = f.ruleId || f.category;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    if (findings.length === 0) {
      const score = optIn ? ' · Индекс защиты: 96/100' : '';
      out.innerHTML = '<span style="color:#10b981;font-weight:700;">✅ Скрытых ловушек и утечек ПДн на странице не найдено' + score + '</span>';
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