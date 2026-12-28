# LEO Open Core — Local-First Security Suite for AI Agents & Documents (Zero-Raw-Bytes)

[English](./README.md) | [Русский](./README.ru.md)

**LEO Open Core** is a zero-dependency, client-side security toolkit designed to protect documents, AI agent configs, and web forms from PII leaks, exposed secrets, and hidden prompt injections.

> **Core Guarantee — Zero-Raw-Bytes:**  
> All parsing, checksum validation, tokenization, and DOM inspection run **100% locally in browser or CLI memory**. Zero bytes of your source documents, configs, or keys are ever sent to a server (verifiable via DevTools Network tab or Offline mode).

## Live Web Tools

* **Leo MCP & Prompt Linter** (mcp.leocore.kz) — client-side audit for mcp.json, claude_desktop_config.json, and .cursorrules. Catches exposed tokens, DB URI passwords (including @ in passwords), zero-width characters (\u200B), malicious Base64 payloads, path traversal (../, /), disabled TLS, and unbounded autoApprove arrays. Generates sanitized fixed-mcp.json or fixed-cursorrules.md.
* **Leo Doc-Sanitizer** (leocore.kz / docs.leocore.kz) — local redaction for .docx, .pdf, .xlsx, .csv, and .txt. Masks KZ IIN/BIN, RU INN/SNILS, IBANs, phone numbers, names, and amounts using deterministic FNV-1a tokenization while keeping dates and contract structure intact for LLM review.
* **Leo Agent-Ready Scanner** (scanner.leocore.kz) — DOMParser-based audit of web pages and checkout forms against AI browser hijacking (hidden CSS layers, malicious aria-label / data-* / comments, exposed DOM secrets, and payment buttons lacking HITL or CAPTCHA barriers).

## Repository Structure

* packages/core-kernel/ — zero-dependency FNV-1a tokenization and checksum validators (KZ IIN/BIN, RU INN/SNILS).
* packages/sensor-base/ — local rule engine and opt-in anonymized signature queue.
* apps/mcp-linter/ — web UI for auditing MCP configs and .cursorrules.
* apps/doc-sanitizer/ — web UI for client-side document redaction.
* apps/agent-scanner/ — web UI for DOM and form security auditing.
* apps/ghost-qa/ — chaos fuzzer and Zeller delta-minimization (ddmin) runner for SPA resilience.

## Quick Start & Tests (Node.js 20+)

    node --test packages/core-kernel/core.test.js
    node --test apps/ghost-qa/chaos.test.js

## Privacy (Opt-In Give-to-Get)

* Every audit and redaction tool works offline after page load.
* If you explicitly check the opt-in box to unlock auto-generated templates, only anonymized rule IDs and category counts are sent — never raw text, URLs, or credentials.

## License & Contact

* License: [MIT](./LICENSE)
* Support & Inquiries: @Leocoreadmin on Telegram
