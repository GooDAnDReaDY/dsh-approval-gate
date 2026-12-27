// lib/timeline-lifecycle.js
// Timeline construction and session lifecycle cleanup (#205).

import { TimelineService } from "./timeline-service.js";
import { bestEffort } from "./best-effort.js";

/**
 * Builds a TimelineService from plugin config.
 *
 * @param {{ turnCard?: any, engine?: any, cfg?: any }} deps
 * @returns {TimelineService}
 */
export function createTimelineService({ turnCard, engine, cfg = {} }) {
  return new TimelineService({
    turnCardTracker: turnCard,
    learner: engine ? engine.learner : null,
    engine,
    showToolbarBadge: cfg.showToolbarBadge !== false,
    publicOrigin: cfg.publicOrigin || "",
    maxRouteBodyBytes: cfg.maxRouteBodyBytes !== undefined ? cfg.maxRouteBodyBytes : 1048576,
    maxSessions: cfg.maxTimelineSessions !== undefined ? cfg.maxTimelineSessions : 50,
    sessionTtlMs: cfg.timelineSessionTtlMs !== undefined ? cfg.timelineSessionTtlMs : 21600000,
  });
}

/**
 * Drops the retained timeline of a disposed session (#205).
 * Safe on hosts that do not emit session/disposed.
 *
 * @param {any} ctx
 * @param {any} timeline
 * @returns {any} detach function when available
 */
export function attachTimelineSessionCleanup(ctx, timeline) {
  if (!ctx || typeof ctx.on !== "function" || !timeline) return null;
  const onDisposed = (payload) => {
    bestEffort(
      "timeline.clearSession",
      () => {
        const sid = payload && (payload.sessionId || payload.id || (payload.session && payload.session.id));
        if (sid) timeline.clearSession(String(sid));
      },
      ctx && ctx.logger,
      null
    );
  };
  let detach = null;
  try {
    detach = ctx.on("session/disposed", onDisposed);
  } catch (err) {
    // Hosts that do not emit session/disposed are supported: probe failures stay at debug level.
    if (ctx.logger && typeof ctx.logger.debug === "function") {
      ctx.logger.debug(`[dsh-approval-gate] session/disposed hook unavailable: ${err?.message || err}`);
    }
  }
  if (typeof detach === "function" && typeof ctx.effect === "function") {
    ctx.effect(() => detach, "dsh-approval-gate: timeline session cleanup");
  }
  return detach;
}
