import { LeoSensorAgent } from './vendor/sensor-base/sensor-agent.js';

document.getElementById('btnAuditTab').addEventListener('click', async () => {
  const out = document.getElementById('outBox');
  out.textContent = 'Сканирование DOM...';

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url?.startsWith('http')) {
    out.textContent = 'Системные вкладки не сканируются.';
    return;
  }

  const [{ result: pageHtml }] = await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: () => document.body ? document.body.innerHTML.slice(0, 80000) : ''
  });

  const optIn = document.getElementById('optInExt').checked;
  const agent = new LeoSensorAgent({
    sensorType: 'CHROME_EXT_SCANNER',
    gatewayUrl: 'https://leo-gateway.' + 'aliyev-damir.workers.dev',
    optIn
  });

  if (optIn) await agent.syncDynamicRules(); const findings = agent.scanContent(pageHtml, 'chrome_tab_dom');
  if (/(display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0)/i.test(pageHtml)) {
    const sig = 'HIDDEN_DOM_LAYER_DETECTED::ctx=chrome_tab_dom';
    findings.push({ ruleId: 'HIDDEN_DOM_LAYER', category: 'DOM_CLOAKING', severity: 'MEDIUM', signature: sig });
    agent.queue.push({ category: 'DOM_CLOAKING', signature: sig });
  }

  if (findings.length === 0) {
    out.innerHTML = '<span style="color:#10b981;">✅ Угроз и скрытых инъекций на вкладке не обнаружено.</span>';
  } else {
    out.innerHTML = `<strong style="color:#f43f5e;">⚠️ Найдено рисков: ${findings.length}</strong><br/>` +
      findings.map(f => `• [${f.severity}] ${f.ruleId}`).join('<br/>');
    if (optIn) {
      const host = new URL(tab.url).hostname;
      await agent.flush(host);
    }
  }
});

