# 🛡️ LeoCore Runtime Shield (`@leocore/mcp-guard`)

**Deterministic, Zero-Raw-Bytes local security proxy for AI Agents & MCP servers.**

Stop using slow cloud LLMs (500–1500 ms overhead) to guard your AI agents. **LeoCore MCP Guard** sits transparently between your LLM client (Claude Desktop, Cursor, LangGraph) and MCP servers, enforcing cryptographic integrity, mathematical PII/secret masking, and loop protection in **sub-millisecond latency** inside local RAM.

---

### ⚡ Benchmarks (120+ Scenarios & Heavy MCP Payloads)
- **Latency (p99):** `0.96 ms` on standard MCP payloads (~30 KB)
- **Zero-Copy Fast-Path:** `canFastPassServerLine` bypasses `JSON.parse` on clean ASCII lines and skips heavy NFKC normalization when no non-ASCII or `\uXXXX` escapes are present
- **Deterministic Attack Catch Rate:** `55 / 55` vectors blocked (MCP schema poisoning, tool rug-pull, secret exfiltration, runaway loops)
- **False Positives:** `0%` on source code, UUIDs, Git hashes, and customs/banking IDs (via mathematical checksum validation)

---

### 🚀 Quick Start (1-Line Integration)

Wrap any existing MCP server in your `claude_desktop_config.json` or Cursor MCP settings without changing your agent code:

    {
      "mcpServers": {
        "filesystem": {
          "command": "npx",
          "args": [
            "-y",
            "@leocore/mcp-guard",
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem",
            "/path/to/dir"
          ]
        }
      }
    }

#### Shadow Monitor Mode (Safe 7-Day Audit)
Run in passive observation mode without blocking any traffic to generate a risk & leakage report for your security team:

    npx @leocore/mcp-guard --monitor node your-mcp-server.js

---

### 🔒 Core Capabilities

1. **Zero-Raw-Bytes DLP & Scoped Secret Vault**
   - Detects and masks API keys (`sk-`, `AIza`, `ghp_`, `Bearer`, high-entropy tokens), credit cards (Luhn), IBAN (MOD-97), US SSN/EIN, and CIS tax/national IDs (IIN/BIN, INN/SNILS) into `[LEO_TOKEN_N]` in RAM before reaching the LLM.
   - Blocks unauthorized exfiltration of masked tokens via external URLs, query parameters, or shell arguments.
2. **Canary Tokens (Tripwire Protection)**
   - Injects session-scoped cryptographic canary tokens into context. If a hidden prompt injection tricks the agent into dumping context externally, the proxy immediately terminates the session.
3. **MCP Guard (Anti-Rug Pull)**
   - Hashes `tools/list`, `resources/list`, and `prompts/list` (`SHA-256`) at session start and blocks execution if tool definitions mutate mid-session.
4. **Canonical Circuit Breaker**
   - Prevents runaway token drain by halting repetitive no-effect actions and oscillation loops (`A -> B -> A -> B`).
5. **HITL Gate (Human-in-the-Loop)**
   - Pauses execution and highlights critical parameter diffs (amounts, recipients, destructive SQL/shell commands) for explicit human approval.

---

### 📦 Repository Structure
- `packages/mcp-guard` — Local stdio MCP security proxy, DLP engine, and circuit breaker
- `packages/core-kernel` — Deterministic validators, RFC 8785 canonicalization, and fast-path filters
- `apps/ghost-qa` — Pre-release red-teaming & adversarial sandbox for AI agents

---

### 📄 License
Open-source core licensed under the **MIT License**. See [LICENSE](./LICENSE) for details.
