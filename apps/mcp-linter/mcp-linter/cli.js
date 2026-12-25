#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { LeoSensorAgent } from "../../packages/sensor-base/sensor-agent.js";
import { fnv1aHash } from "../../packages/core-kernel/index.js";

export async function lintAgentConfig(rawContent, fileName = "mcp.json", optIn = false) {
  const agent = new LeoSensorAgent({
    sensorType: "LEO_MCP_LINTER_CLI",
    gatewayUrl: "https://leo-gateway." + "aliyev-damir.workers.dev",
    optIn
  });
  if (optIn) await agent.syncDynamicRules();
  const findings = agent.scanContent(rawContent, fileName);
  let toolsCount = 0;
  let highRiskCount = 0;
  if (fileName.endsWith(".json")) {
    try {
      const parsed = JSON.parse(rawContent);
      const servers = parsed.mcpServers ? Object.keys(parsed.mcpServers) : [];
      toolsCount = servers.length;
      for (const srv of servers) {
        const sStr = JSON.stringify(parsed.mcpServers[srv]);
        const risky = /(exec|shell|bash|terminal|eval|transfer|payment|delete_all|drop_table)/i.test(srv + sStr);
        const hasHitl = /(hitl|confirm|approval|max_amount)/i.test(sStr);
        if (risky && !hasHitl) {
          highRiskCount++;
          const sig = "UNBOUNDED_HIGH_RISK_MCP_TOOL::ctx=" + fileName;
          findings.push({ ruleId: "UNBOUNDED_HIGH_RISK_MCP_TOOL", category: "MCP_TOPOLOGY", severity: "HIGH", signature: sig });
          agent.queue.push({ category: "MCP_TOPOLOGY", signature: sig });
        }
      }
    } catch {}
  }
  const astHash = "mcp_" + fnv1aHash(fileName + ":" + toolsCount + ":" + highRiskCount, "LEO_MCP_AST");
  const telemetry = optIn ? await agent.flush("ide-linter-cli") : { sent: 0 };
  return { findings, topology_ast_hash: astHash, toolsCount, highRiskCount, telemetry };
}

const targetFile = process.argv[2];
const optInFlag = process.argv.includes("--opt-in");
if (targetFile && fs.existsSync(targetFile)) {
  const content = fs.readFileSync(path.resolve(targetFile), "utf8");
  const rep = await lintAgentConfig(content, path.basename(targetFile), optInFlag);
  console.log(JSON.stringify(rep, null, 2));
}