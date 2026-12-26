export function renderLeoNav(containerId, lang = "ru") {
  const el = document.getElementById(containerId);
  if (!el) return;
  const base = ["leocore", "kz"].join(".");
  const host = (typeof window !== "undefined" && window.location) ? window.location.hostname : "";
  const isEn = lang === "en";

  const items = [
    { sub: "docs",    color: "#38bdf8", ru: "Очиститель договоров (РК/РФ)", en: "Doc Sanitizer (KZ/RU)" },
    { sub: "mcp",     color: "#fbbf24", ru: "Проверка ИИ-агентов (MCP)",     en: "AI Agent Linter (MCP)" },
    { sub: "scanner", color: "#a78bfa", ru: "Защита сайтов (Scanner)",       en: "Web Guard (Scanner)" },
    { sub: "logs",    color: "#2dd4bf", ru: "Очистка логов (Logs)",          en: "Log Scrubber (Logs)" },
    { sub: "ved",     color: "#34d399", ru: "ВЭД-терминал (KEDEN)",          en: "Customs Terminal (KEDEN)" }
  ];

  el.innerHTML = items.map(item => {
    const href = "https://" + [item.sub, base].join(".");
    const active = host === [item.sub, base].join(".") || (item.sub === "docs" && host === base);
    const border = active ? `border:1px solid ${item.color}55;background:${item.color}14;` : "";
    const label = isEn ? item.en : item.ru;
    return `<a href="${href}" style="color:${item.color};${border}">${label}</a>`;
  }).join("");
}