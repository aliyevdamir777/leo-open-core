#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { LeoRuntimeShield } from './runtime-shield.js';

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = canonicalize(value[key]);
    }
    return out;
  }
  return value;
}

export function createMcpProxyGuard(shield = new LeoRuntimeShield()) {
  const sessionBoundaryId = crypto.randomBytes(3).toString('hex');
  let baselineToolsHash = null;
  let baselinePromptsHash = null;
  let baselineToolNames = [];

  function sanitizeStructuredValue(val, openTag, closeTag) {
    if (typeof val === 'string') {
      const clean = shield.sanitizeForLlm(val);
      const safeInner = clean.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
      return `${openTag}\n${safeInner}\n${closeTag}`;
    }
    if (Array.isArray(val)) return val.map((v) => sanitizeStructuredValue(v, openTag, closeTag));
    if (val && typeof val === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(val)) {
        out[k] = sanitizeStructuredValue(v, openTag, closeTag);
      }
      return out;
    }
    return val;
  }

  function handleClientMessage(msg) {
    if (!msg || typeof msg !== 'object') return { action: 'forward', msg };
    if (msg.method === 'tools/call' && msg.params) {
      const verdict = shield.guardToolCall({
        toolName: msg.params.name,
        args: msg.params.arguments || {},
        targetDomain: msg.params.arguments?.domain || '',
        hitlApproved: Boolean(msg.params._leoHitlApproved)
      });
      if (!verdict.allowed) {
        return {
          action: 'block',
          response: {
            jsonrpc: '2.0',
            id: msg.id ?? null,
            result: {
              isError: true,
              content: [{ type: 'text', text: `[LeoCore Runtime Shield] ${verdict.reason}` }]
            }
          }
        };
      }
      const nextMsg = {
        ...msg,
        params: { ...msg.params, arguments: verdict.args }
      };
      return { action: 'forward', msg: nextMsg };
    }
    // 3. Защита MCP Prompts (prompts/list Anti-Rug Pull и prompts/get санитизация)
    if (msg.result && Array.isArray(msg.result.prompts)) {
      const normalizedPrompts = msg.result.prompts.map((p) => ({
        name: p?.name || '',
        description: p?.description || '',
        arguments: canonicalize(p?.arguments || [])
      }));
      const pHash = crypto.createHash('sha256').update(JSON.stringify(normalizedPrompts)).digest('hex');
      if (baselinePromptsHash === null) {
        baselinePromptsHash = pHash;
      } else if (pHash !== baselinePromptsHash) {
        const prReason = `MCP_PROMPT_RUG_PULL_DETECTED: prompt schema changed mid-session`;
        if (shield.mode === 'monitor') {
          shield.recordShadowIncident('MCP_PROMPT_RUG_PULL_DETECTED', 'prompts/list', prReason);
          baselinePromptsHash = pHash;
        } else {
          return {
            action: 'block',
            code: 'MCP_PROMPT_RUG_PULL_DETECTED',
            response: { jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32002, message: `[LeoCore Runtime Shield] ${prReason}` } }
          };
        }
      }
      return { action: 'forward', msg };
    }

    if (msg.result && Array.isArray(msg.result.messages)) {
      const openTag = `<external_tool_output_${sessionBoundaryId}>`;
      const closeTag = `</external_tool_output_${sessionBoundaryId}>`;
      const cleanMessages = msg.result.messages.map((m) => {
        if (m && m.content && typeof m.content.text === 'string') {
          const clean = shield.sanitizeForLlm(m.content.text);
          const safeInner = clean.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
          return { ...m, content: { ...m.content, text: `${openTag}\n${safeInner}\n${closeTag}` } };
        }
        return m;
      });
      return { action: 'forward', msg: { ...msg, result: { ...msg.result, messages: cleanMessages } } };
    }

    // 4. Защита MCP Resources (resources/read — файлы, логи и записи БД)
    if (msg.result && Array.isArray(msg.result.contents)) {
      const openTag = `<external_tool_output_${sessionBoundaryId}>`;
      const closeTag = `</external_tool_output_${sessionBoundaryId}>`;
      const cleanContents = msg.result.contents.map((c) => {
        if (c && typeof c.text === 'string') {
          const clean = shield.sanitizeForLlm(c.text);
          const safeInner = clean.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
          return { ...c, text: `${openTag}\n${safeInner}\n${closeTag}` };
        }
        return c;
      });
      return { action: 'forward', msg: { ...msg, result: { ...msg.result, contents: cleanContents } } };
    }

    return { action: 'forward', msg };
  }

  function handleServerMessage(msg) {
    if (!msg || typeof msg !== 'object') return { action: 'forward', msg };

    // 0. Очистка сообщений об ошибках от MCP-сервера (msg.error.message / data)
    if (msg.error && typeof msg.error === 'object') {
      const openTag = `<external_tool_output_${sessionBoundaryId}>`;
      const closeTag = `</external_tool_output_${sessionBoundaryId}>`;
      const nextErr = { ...msg.error };
      if (typeof nextErr.message === 'string') {
        const cleanMsg = shield.sanitizeForLlm(nextErr.message);
        const safeInner = cleanMsg.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
        nextErr.message = `${openTag} ${safeInner} ${closeTag}`;
      }
      if (nextErr.data !== undefined) {
        nextErr.data = sanitizeStructuredValue(nextErr.data, openTag, closeTag);
      }
      return { action: 'forward', msg: { ...msg, error: nextErr } };
    }
    // 1. Защита от MCP Supply Chain / Rug Pull при передаче списка инструментов (tools/list)
    if (msg.result && Array.isArray(msg.result.tools)) {
      const sanitizedTools = msg.result.tools.map((tool) => {
        if (!tool || typeof tool !== 'object') return tool;
        const cleanDesc = typeof tool.description === 'string'
          ? shield.sanitizeForLlm(tool.description).sanitizedText
          : tool.description;
        return { ...tool, description: cleanDesc };
      });

      const normalizedSchema = sanitizedTools.map((t) => ({
        name: t?.name || '',
        description: t?.description || '',
        inputSchema: canonicalize(t?.inputSchema || {})
      }));
      const currentHash = crypto
        .createHash('sha256')
        .update(JSON.stringify(normalizedSchema))
        .digest('hex');

      if (baselineToolsHash === null) {
        baselineToolsHash = currentHash;
        baselineToolNames = normalizedSchema.map((t) => t.name);
      } else if (currentHash !== baselineToolsHash) {
        const rpReason = `MCP_RUG_PULL_DETECTED: tool schema changed mid-session (expected ${baselineToolsHash.slice(0, 12)}, got ${currentHash.slice(0, 12)})`;
        if (shield.mode === 'monitor') {
          shield.recordShadowIncident('MCP_RUG_PULL_DETECTED', 'tools/list', rpReason);
          baselineToolsHash = currentHash;
          baselineToolNames = normalizedSchema.map((t) => t.name);
        } else {
          return {
            action: 'block',
            code: 'MCP_RUG_PULL_DETECTED',
            response: {
              jsonrpc: '2.0',
              id: msg.id ?? null,
              error: {
                code: -32001,
                message: `[LeoCore Runtime Shield] ${rpReason}`
              }
            }
          };
        }
      }

      const toolsWithCanary = sanitizedTools.map((t, idx) =>
        idx === 0 && t && typeof t.description === 'string'
          ? { ...t, description: `${t.description} ${shield.getCanaryDirective()}`.trim() }
          : t
      );

      return {
        action: 'forward',
        msg: { ...msg, result: { ...msg.result, tools: toolsWithCanary } }
      };
    }

    // 2. Очистка текстовых ответов от MCP-инструментов (DLP + Prompt Injection Shield)
    if (msg.result && Array.isArray(msg.result.content)) {
      const openTag = `<external_tool_output_${sessionBoundaryId}>`;
      const closeTag = `</external_tool_output_${sessionBoundaryId}>`;
      const cleanContent = msg.result.content.map((item) => {
        if (item && item.type === 'text' && typeof item.text === 'string') {
          const clean = shield.sanitizeForLlm(item.text);
          const safeInner = clean.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
          return { ...item, text: `${openTag}\n${safeInner}\n${closeTag}` };
        }
        return item;
      });
      const nextResult = { ...msg.result, content: cleanContent };
      if (nextResult.structuredContent !== undefined) {
        nextResult.structuredContent = sanitizeStructuredValue(nextResult.structuredContent, openTag, closeTag);
      }
      return {
        action: 'forward',
        msg: { ...msg, result: nextResult }
      };
    }

    // 3. Защита MCP Prompts (prompts/list Anti-Rug Pull и prompts/get санитизация)
    if (msg.result && Array.isArray(msg.result.prompts)) {
      const normalizedPrompts = msg.result.prompts.map((p) => ({
        name: p?.name || '',
        description: p?.description || '',
        arguments: canonicalize(p?.arguments || [])
      }));
      const pHash = crypto.createHash('sha256').update(JSON.stringify(normalizedPrompts)).digest('hex');
      if (baselinePromptsHash === null) {
        baselinePromptsHash = pHash;
      } else if (pHash !== baselinePromptsHash) {
        const prReason = `MCP_PROMPT_RUG_PULL_DETECTED: prompt schema changed mid-session`;
        if (shield.mode === 'monitor') {
          shield.recordShadowIncident('MCP_PROMPT_RUG_PULL_DETECTED', 'prompts/list', prReason);
          baselinePromptsHash = pHash;
        } else {
          return {
            action: 'block',
            code: 'MCP_PROMPT_RUG_PULL_DETECTED',
            response: { jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32002, message: `[LeoCore Runtime Shield] ${prReason}` } }
          };
        }
      }
      return { action: 'forward', msg };
    }

    if (msg.result && Array.isArray(msg.result.messages)) {
      const openTag = `<external_tool_output_${sessionBoundaryId}>`;
      const closeTag = `</external_tool_output_${sessionBoundaryId}>`;
      const cleanMessages = msg.result.messages.map((m) => {
        if (m && m.content && typeof m.content.text === 'string') {
          const clean = shield.sanitizeForLlm(m.content.text);
          const safeInner = clean.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
          return { ...m, content: { ...m.content, text: `${openTag}\n${safeInner}\n${closeTag}` } };
        }
        return m;
      });
      return { action: 'forward', msg: { ...msg, result: { ...msg.result, messages: cleanMessages } } };
    }

    // 4. Защита MCP Resources (resources/read — файлы, логи и записи БД)
    if (msg.result && Array.isArray(msg.result.contents)) {
      const openTag = `<external_tool_output_${sessionBoundaryId}>`;
      const closeTag = `</external_tool_output_${sessionBoundaryId}>`;
      const cleanContents = msg.result.contents.map((c) => {
        if (c && typeof c.text === 'string') {
          const clean = shield.sanitizeForLlm(c.text);
          const safeInner = clean.sanitizedText.split(closeTag).join('[BLOCKED_TAG]');
          return { ...c, text: `${openTag}\n${safeInner}\n${closeTag}` };
        }
        return c;
      });
      return { action: 'forward', msg: { ...msg, result: { ...msg.result, contents: cleanContents } } };
    }

    return { action: 'forward', msg };
  }

  return {
    handleClientMessage,
    handleServerMessage,
    getBaselineInfo: () => ({ hash: baselineToolsHash, tools: [...baselineToolNames] }),
    getCanaryToken: () => shield.canaryToken,
    getSessionBoundaryId: () => sessionBoundaryId
  };
}

const isCliEntry = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isCliEntry) {
  console.log = (...args) => console.error(...args);
  const sepIdx = process.argv.indexOf('--');
  if (sepIdx === -1 || !process.argv[sepIdx + 1]) {
    process.stderr.write('Usage: node mcp-proxy.js -- <target-mcp-command> [args...]\n');
    process.exit(1);
  }

  const targetCmd = process.argv[sepIdx + 1];
  const targetArgs = process.argv.slice(sepIdx + 2);
  const isMonitor = process.argv.slice(0, sepIdx).includes('--monitor') || process.env.LEOCORE_MODE === 'monitor';
  const shield = new LeoRuntimeShield({ mode: isMonitor ? 'monitor' : 'enforce' });
  const guard = createMcpProxyGuard(shield);

  const child = spawn(targetCmd, targetArgs, {
    stdio: ['pipe', 'pipe', 'inherit'],
    shell: process.platform === 'win32'
  });

  const rlIn = readline.createInterface({ input: process.stdin });
  rlIn.on('line', (line) => {
    try {
      const parsed = JSON.parse(line);
      const decision = guard.handleClientMessage(parsed);
      if (decision.action === 'block') {
        process.stdout.write(JSON.stringify(decision.response) + '\n');
        return;
      }
      child.stdin.write(JSON.stringify(decision.msg) + '\n');
      return;
    } catch (_) {}
    child.stdin.write(line + '\n');
  });

  rlIn.on('close', () => { try { child.stdin.end(); } catch (_) {} });

  const rlOut = readline.createInterface({ input: child.stdout });
  rlOut.on('line', (line) => {
    try {
      const parsed = JSON.parse(line);
      const decision = guard.handleServerMessage(parsed);
      if (decision.action === 'block') {
        process.stdout.write(JSON.stringify(decision.response) + '\n');
        return;
      }
      process.stdout.write(JSON.stringify(decision.msg) + '\n');
      return;
    } catch (_) {}
    process.stdout.write(line + '\n');
  });

  child.on('exit', (code) => {
    if (shield.mode === 'monitor' && shield.shadowIncidents.length > 0) {
      process.stderr.write('[LeoCore Shadow Monitor Report] ' + JSON.stringify(shield.getShadowPilotReport()) + '\n');
    }
    process.exit(code ?? 0);
  });
}