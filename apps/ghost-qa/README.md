# Ghost-QA: Browser DOM X-Ray & Zeller ddmin Reducer

**Stop wasting LLM tokens debugging flaky browser agents. Reproduce UI & agent failures in 1-3 deterministic Playwright steps using Zeller's ddmin algorithm.**

Zero external dependencies. Zero LLM API calls. Pure client-side JavaScript.

## Why Ghost-QA?

When a Playwright script or browser agent fails after 40 noisy clicks, reading raw logs wastes time and tokens. Ghost-QA automates the boring part:

1. **Zeller's Delta Debugging (ddmin) for Browser Paths:** Automatically shrinks a 40-step failure trace down to the exact 1-2 steps that trigger the crash, then outputs a copy-pasteable **Playwright .spec.ts** test and an **AI Fix Prompt** for Cursor / Claude.
2. **Passive Agent-Ready DOM X-Ray (0 LLM Tokens):** Scores page readiness (0-100), catches horizontal layout overflows (LAYOUT_OVERFLOW), and flags blind interactive controls missing aria-label attributes without calling any external API.
3. **Lightweight DOM Micro-Sanitizer (< 5 KB):** Strips aria-hidden blocks, Zero-Width Unicode characters (\u200B), and transparent click-jacking overlays in ~50 lines of dependency-free JS.

## Quick Start

    node --test apps/ghost-qa/chaos.test.js

## License

MIT