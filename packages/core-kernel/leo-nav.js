export function renderLeoNav(containerId, lang = "ru") {
  const el = document.getElementById(containerId);
  if (!el) return;
  const base = ["leocore", "kz"].join(".");
  const host = (typeof window !== "undefined" && window.location) ? window.location.hostname : "";
  const isEn = lang === "en";

  const items = [
    { sub: "docs",    color: "#94a3b8", ru: "Очиститель договоров (РК/РФ)", en: "Doc Sanitizer (KZ/RU)" },
    { sub: "mcp",     color: "#94a3b8", ru: "Проверка ИИ-агентов (MCP)",     en: "AI Agent Linter (MCP)" },
    { sub: "scanner", color: "#94a3b8", ru: "Защита сайтов (Scanner)",       en: "Web Guard (Scanner)" },
    { sub: "logs",    color: "#94a3b8", ru: "Очистка логов (Logs)",          en: "Log Scrubber (Logs)" },
    { sub: "ved",     color: "#94a3b8", ru: "ВЭД-терминал (KEDEN)",          en: "Customs Terminal (KEDEN)" }
  ];

  el.innerHTML = items.map(item => {
    const href = "https://" + [item.sub, base].join(".");
    const active = host === [item.sub, base].join(".") || (item.sub === "docs" && host === base);
    const border = active ? "border:1px solid rgba(16,185,129,0.4);background:rgba(16,185,129,0.14);color:#34d399;font-weight:600;" : "color:#94a3b8;";
    const label = isEn ? item.en : item.ru;
    return `<a href="${href}" style="${border}">${label}</a>`;
  }).join("");
}