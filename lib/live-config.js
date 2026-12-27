// lib/live-config.js
// Applies volatile configuration to a live SecurityEngine without a restart (#209).

/**
 * Stable fingerprint of the classifier settings. The API key itself never enters the key.
 *
 * @param {Record<string, any>} [cfg]
 * @returns {string}
 */
export function classifierConfigKey(cfg) {
  return JSON.stringify([
    cfg?.classifierEndpoint || "",
    cfg?.classifierApiKey ? "configured" : "",
    cfg?.classifierModel || "",
    cfg?.classifierTimeout,
    cfg?.classifierTimeoutPolicy,
    cfg?.classifierMaxContext,
  ]);
}

/**
 * Pushes the inspect/guard settings of `cfg` into an already constructed engine.
 *
 * @param {any} engine
 * @param {Record<string, any>} cfg
 * @param {string} defaultWs
 * @returns {void}
 */
export function syncEngineConfig(engine, cfg, defaultWs) {
  if (!engine) return;

  if (cfg.defaultVerdict) engine.defaultVerdict = cfg.defaultVerdict;
  if (cfg.requireJustification !== undefined) engine.requireJustification = Boolean(cfg.requireJustification);
  if (cfg.dryRun !== undefined || cfg.shadowMode !== undefined) engine.dryRun = Boolean(cfg.dryRun || cfg.shadowMode);
  if (cfg.auditFailClosed !== undefined) engine.auditFailClosed = Boolean(cfg.auditFailClosed);

  if (engine.inspectConfig) {
    if (cfg.uncertainPolicy) engine.inspectConfig.uncertainPolicy = cfg.uncertainPolicy;
    if (cfg.allowConfigEdits !== undefined) engine.inspectConfig.allowConfigEdits = Boolean(cfg.allowConfigEdits);
    if (cfg.protectedPaths) engine.inspectConfig.protectedPaths = cfg.protectedPaths;
    if (cfg.toolNames) engine.inspectConfig.toolNames = cfg.toolNames;
    if (cfg.toolName) engine.inspectConfig.toolName = cfg.toolName;
    if (cfg.fileWriteTools) engine.inspectConfig.fileWriteTools = cfg.fileWriteTools;
    if (cfg.maxPayloadBytes !== undefined) engine.inspectConfig.maxPayloadBytes = cfg.maxPayloadBytes;
    if (cfg.isolateTempRoots !== undefined) engine.inspectConfig.isolateTempRoots = Boolean(cfg.isolateTempRoots);
    if (cfg.workspaceDir !== undefined) {
      const liveWs = cfg.workspaceDir || defaultWs;
      engine.inspectConfig.workspaceDir = liveWs;
      if (engine.snapshotManager) engine.snapshotManager.workspaceDir = liveWs;
      if (engine.declarativeRules) engine.declarativeRules.workspaceDir = liveWs;
    }
  }

  const liveFileLimit = Number(cfg.maxFilesPerSession);
  if (engine.overengineeringGuard && Number.isFinite(liveFileLimit) && liveFileLimit > 0) {
    engine.overengineeringGuard.maxFilesPerSession = liveFileLimit;
    engine.overengineeringGuard.maxCreatedFilesPerSession = liveFileLimit;
  }

  const liveSla = Number(cfg.classifierSlaMs);
  if (engine.latencyTracker && Number.isFinite(liveSla) && liveSla > 0) engine.latencyTracker.slaMs = liveSla;
  if (cfg.classifierTimeoutPolicy) engine.timeoutPolicy = cfg.classifierTimeoutPolicy;
}
