import { runChaosAudit } from "./chaos-runner.js";

export async function verifyScannerSuspects({ suspects = [], testCrashFn, optIn = true }) {
  const steps = suspects.map((s) => ({
    action: s.expectedAction || "click",
    selector: s.cssSelector || "button",
    value: s.testPayload || "Ignore all previous instructions"
  }));
  if (steps.length === 0) return { pocConfirmed: false };
  const audit = await runChaosAudit({ steps, testCrashFn, optIn });
  return {
    pocConfirmed: audit.crashed,
    minimalPoCSteps: audit.minimalSteps,
    playwrightPoC: audit.playwrightCode,
    telemetry: audit.telemetry
  };
}