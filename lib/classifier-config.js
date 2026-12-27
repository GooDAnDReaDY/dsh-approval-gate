// lib/classifier-config.js
// Semantic classifier construction and configuration warnings (#207).

import { LlmClassifier } from "./classifier.js";

let classifierModelWarned = false;

/**
 * Warns once when an endpoint is configured without a model id.
 * A missing model must never be replaced with a hardcoded third-party model (#207).
 *
 * @param {any} ctx
 */
export function warnClassifierModelMissing(ctx) {
  if (classifierModelWarned) return;
  classifierModelWarned = true;
  if (ctx && ctx.logger && typeof ctx.logger.warn === "function") {
    ctx.logger.warn(
      "[dsh-approval-gate] classifierEndpoint is set but classifierModel is empty; semantic classifier stays disabled (#207)"
    );
  }
}

/**
 * Builds the semantic classifier only when both endpoint and model id are configured.
 * A missing model never falls back to a hardcoded third-party model (#207).
 *
 * @param {any} cfg
 * @param {any} [ctx]
 * @returns {LlmClassifier | null}
 */
export function createClassifier(cfg = {}, ctx) {
  const model = String(cfg.classifierModel || "").trim();
  if (cfg.classifierEndpoint && !model) {
    warnClassifierModelMissing(ctx);
    return null;
  }
  if (!cfg.classifierEndpoint || !model) return null;
  return new LlmClassifier({
    endpoint: cfg.classifierEndpoint,
    apiKey: cfg.classifierApiKey,
    model,
    timeoutMs: cfg.classifierTimeout,
    timeoutPolicy: cfg.classifierTimeoutPolicy,
    maxContextChars: cfg.classifierMaxContext,
  });
}
