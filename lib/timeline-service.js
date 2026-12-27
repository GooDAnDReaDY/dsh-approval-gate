// lib/timeline-service.js
// Session Audit Timeline, Learned Rules & WebServer REST Service for DSH Approval Gate (#82, #60, #74, #86, #84, #49, #116).

import { generateDiffLines, groupHunks, formatUnifiedDiff } from "./diff-viewer.js";
import { isLoopbackHost } from "./loopback.js";
import { bestEffort, resolveService } from "./best-effort.js";
import { normalizeWhitelistPaths } from "./whitelist.js";

/**
 * @typedef {Object} TimelineEvent
 * @property {string} id
 * @property {string} sessionId
 * @property {string | number} [turnId]
 * @property {number} timestamp
 * @property {string} tool
 * @property {string} [command]
 * @property {string} [snippet]
 * @property {'allow' | 'deny' | 'ask' | 'preempted'} verdict
 * @property {string} [stage]
 * @property {string} [reason]
 * @property {number} [durationMs]
 * @property {number | null} [expiresAt]
 * @property {number | null} [countdownSec]
 * @property {Object} [diffMeta]
 */

/**
 * TimelineService: records call history per session and exposes query & webServer routes (#82).
 */
/**
 * Validates whether an incoming HTTP request is trusted via DSH connection auth or local loopback (#183).
 * @param {any} req
 * @param {any} [ctx]
 * @returns {boolean}
 */
const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function parseOriginHeader(value) {
  if (!value) return null;
  try {
    const u = new URL(String(value));
    return { host: u.host.toLowerCase(), hostname: u.hostname };
  } catch {
    return null;
  }
}

/**
 * Validates whether an incoming HTTP request is trusted via DSH connection auth or local loopback (#183, #203).
 * Fail-closed: X-Forwarded-* headers are never used for authority, and state-changing methods
 * require an explicit same-origin/none Sec-Fetch-Site marker and an Origin matching the request Host.
 *
 * @param {any} req
 * @param {any} [ctx]
 * @param {{ publicOrigin?: string }} [options]
 * @returns {boolean}
 */
function ownerPeer(peer) { return Boolean(peer) && peer.principal?.kind === 'owner'; }

export function isTrustedRequest(req, ctx, options = {}, admittedPeer = undefined) {
  if (!req) return false;
  if (admittedPeer !== undefined) {
    const remote = req.socket?.remoteAddress || req.connection?.remoteAddress || '';
    return ownerPeer(admittedPeer) && Boolean(remote) && isLoopbackHost(remote);
  }
  const logger = ctx && ctx.logger;
  const conn = resolveService(ctx, "connection", logger) || req?.connectionService;
  const hasConnectionAuth = Boolean(conn && typeof conn.requestRejection === "function");

  // Fail closed when connection auth service rejects or throws.
  if (hasConnectionAuth) {
    try {
      const rejection = conn.requestRejection(req);
      if (rejection !== undefined) return false;
    } catch (err) {
      if (logger && typeof logger.warn === "function") {
        logger.warn(`[dsh-approval-gate] auth requestRejection check failed-closed: ${err?.message || err}`);
      }
      return false;
    }
  }

  if (req.headers?.["sec-fetch-site"] === "cross-site") return false;

  // Only the real request Host is authoritative: X-Forwarded-* are client/proxy controlled (#203).
  const host = String(req.headers?.host || "").toLowerCase();
  const publicOrigin = String(options.publicOrigin || req?.dshPublicOrigin || "").toLowerCase();
  const peer = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : "";
  const loopbackPeer = !peer || isLoopbackHost(peer);

  const matchesAuthority = (parsed) => {
    if (!parsed) return false;
    if (host && parsed.host === host) return true;
    if (publicOrigin && (parsed.host === publicOrigin || parsed.hostname === publicOrigin)) return true;
    return false;
  };
  const loopbackSameSite = (parsed) => Boolean(parsed) && isLoopbackHost(parsed.hostname) && loopbackPeer;

  const origin = parseOriginHeader(req.headers?.origin);
  const referer = parseOriginHeader(req.headers?.referer);
  const method = String(req.method || "GET").toUpperCase();

  if (WRITE_METHODS.has(method)) {
    const site = req.headers?.["sec-fetch-site"];
    if (site !== "same-origin" && site !== "none") return false;
    if (!origin) return false;
    if (!matchesAuthority(origin) && !loopbackSameSite(origin)) return false;
    if (!hasConnectionAuth && !loopbackPeer) return false;
    return true;
  }

  if (origin) return matchesAuthority(origin) || loopbackSameSite(origin);
  if (referer) return matchesAuthority(referer) || loopbackSameSite(referer);
  if (peer && !isLoopbackHost(peer)) return false;
  return true;
}

export class TimelineService {
  /**
   * @param {{ maxEventsPerSession?: number, turnCardTracker?: any, learner?: any, engine?: any }} [options]
   */
  constructor(options = {}) {
    this.maxEventsPerSession = options.maxEventsPerSession || 500;
    this.turnCardTracker = options.turnCardTracker || null;
    this.learner = options.learner || null;
    this.engine = options.engine || null;
    this.mode = options.mode || null;
    /** @type {Map<string, TimelineEvent[]>} */
    this._sessions = new Map();
    this._nextId = 1;
    this.customRules = [];
    this.whitelistPaths = [];
    this.showToolbarBadge = options.showToolbarBadge !== false;
    this.publicOrigin = options.publicOrigin || "";
    this.maxRouteBodyBytes = typeof options.maxRouteBodyBytes === "number" ? options.maxRouteBodyBytes : 1048576;
    this.maxSessions = typeof options.maxSessions === "number" ? options.maxSessions : 50;
    this.sessionTtlMs = typeof options.sessionTtlMs === "number" ? options.sessionTtlMs : 6 * 60 * 60 * 1000;
    /** @type {Map<string, { lastActivity: number }>} */
    this._sessionMeta = new Map();
  }

  /**
   * Records a security gate event into session timeline (#82).
   *
   * @param {Object} raw
   * @returns {TimelineEvent}
   */
  recordEvent(raw) {
    const sid = String(raw.sessionId || "default");
    this.pruneSessions();
    const tid = raw.turnId !== undefined && raw.turnId !== null ? raw.turnId : "active";

    let list = this._sessions.get(sid);
    if (!list) {
      list = [];
      this._sessions.set(sid, list);
    }

    const id = `evt_${Date.now()}_${this._nextId++}`;
    const timestamp = raw.timestamp || Date.now();
    let countdownSec = null;
    let expiresAt = null;

    if (raw.verdict === "ask" && typeof raw.timeoutMs === "number" && raw.timeoutMs > 0) {
      expiresAt = timestamp + raw.timeoutMs;
      countdownSec = Math.max(0, Math.round(raw.timeoutMs / 1000));
    }

    /** @type {TimelineEvent} */
    const evt = {
      id,
      sessionId: sid,
      turnId: tid,
      timestamp,
      tool: raw.tool || "bash",
      command: raw.command || "",
      snippet: raw.snippet || "",
      verdict: raw.verdict || "allow",
      stage: raw.stage || "",
      reason: raw.reason || "",
      durationMs: raw.durationMs || 0,
      expiresAt,
      countdownSec,
      diffMeta: raw.diffMeta || null,
    };

    list.push(evt);
    this._sessionMeta.set(sid, { lastActivity: Date.now() });
    this.pruneSessions();
    if (list.length > this.maxEventsPerSession) {
      list.splice(0, list.length - this.maxEventsPerSession);
    }

    // Also forward to TurnCardTracker if attached (#86)
    if (this.turnCardTracker && typeof this.turnCardTracker.recordCall === "function") {
      this.turnCardTracker.recordCall(sid, tid, {
        tool: evt.tool,
        command: evt.command,
        snippet: evt.snippet,
        verdict: evt.verdict,
        reason: evt.reason,
        durationMs: evt.durationMs,
        timestamp: evt.timestamp,
      });
    }

    return evt;
  }

  /**
   * Retrieves timeline events for a given session with optional filtering (#82).
   *
   * @param {string} sessionId
   * @param {Object} [options]
   * @param {'all' | 'blocked' | 'allowed' | 'ask'} [options.filter='all']
   * @param {number} [options.limit=100]
   * @param {number} [options.offset=0]
   * @returns {{ total: number, events: TimelineEvent[] }}
   */
  getEvents(sessionId, options = {}) {
    this.pruneSessions();
    const sid = String(sessionId || "default");
    const list = this._sessions.get(sid) || [];
    const filter = options.filter || "all";
    const limit = typeof options.limit === "number" ? Math.max(1, options.limit) : 100;
    const offset = typeof options.offset === "number" ? Math.max(0, options.offset) : 0;

    let filtered = list;
    if (filter === "blocked") {
      filtered = list.filter((e) => e.verdict === "deny");
    } else if (filter === "allowed") {
      filtered = list.filter((e) => e.verdict === "allow");
    } else if (filter === "ask") {
      filtered = list.filter((e) => e.verdict === "ask");
    }

    const total = filtered.length;
    const reversed = filtered.slice().reverse();
    const paginated = reversed.slice(offset, offset + limit);

    return { total, events: paginated };
  }

  /**
   * Clears timeline events for a specific session.
   *
   * @param {string} sessionId
   */
  clearSession(sessionId) {
    const sid = String(sessionId || "default");
    this._sessions.delete(sid);
    this._sessionMeta.delete(sid);
  }

  /**
   * Evicts expired sessions and keeps the number of retained sessions bounded (#205).
   * Oldest sessions are dropped first once maxSessions is exceeded.
   *
   * @param {number} [now]
   * @returns {number} number of evicted sessions
   */
  pruneSessions(now = Date.now()) {
    let evicted = 0;
    for (const [sid, meta] of this._sessionMeta) {
      const lastActivity = meta && typeof meta.lastActivity === "number" ? meta.lastActivity : 0;
      if (this.sessionTtlMs > 0 && now - lastActivity > this.sessionTtlMs) {
        this._sessions.delete(sid);
        this._sessionMeta.delete(sid);
        evicted += 1;
      }
    }
    while (this.maxSessions > 0 && this._sessionMeta.size > this.maxSessions) {
      let oldestId = null;
      let oldestAt = Infinity;
      for (const [sid, meta] of this._sessionMeta) {
        const at = meta && typeof meta.lastActivity === "number" ? meta.lastActivity : 0;
        if (at < oldestAt) {
          oldestAt = at;
          oldestId = sid;
        }
      }
      if (!oldestId) break;
      this._sessions.delete(oldestId);
      this._sessionMeta.delete(oldestId);
      evicted += 1;
    }
    return evicted;
  }

  /**
   * Registers REST HTTP routes on ctx.webServer for browser UI interaction (#82, #74, #86, #84, #49, #116).
   *
   * @param {any} ctx Cordis context
   * @param {Object} [options]
   * @param {string} [options.prefix='/dsh-approval-gate']
   */
  registerRoutes(ctx, options = {}) {
    const prefix = options.prefix || "/dsh-approval-gate";
    const logger = ctx && ctx.logger;
    const webServer = resolveService(ctx, "webServer", logger);
    if (!webServer || typeof webServer.register !== "function") {
      return;
    }

    const assertAuth = (req, res, peer) => {
      if (!isTrustedRequest(req, ctx, { publicOrigin: this.publicOrigin }, peer)) {
        const conn = resolveService(ctx, "connection", logger) || req?.connectionService;
        let code = 403;
        if (conn && typeof conn.requestRejection === "function") {
          const r = bestEffort("auth.requestRejectionStatus", () => conn.requestRejection(req), logger, 403);
          if (r === 401 || r === 403) code = r;
        }
        jsonResponse(res, code, { ok: false, error: code === 401 ? "Unauthorized" : "Forbidden" });
        return false;
      }
      return true;
    };

    const jsonResponse = (res, status, data) => {
      res.writeHead(status, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-cache, no-store, must-revalidate",
      });
      res.end(JSON.stringify(data));
    };

    const parseBody = (req, res) =>
      new Promise((resolve) => {
        const limit = this.maxRouteBodyBytes;
        const chunks = [];
        let size = 0;
        let settled = false;
        const abort = (status, message) => {
          if (settled) return;
          settled = true;
          if (res && typeof res.writeHead === "function" && !res.headersSent) {
            jsonResponse(res, status, { ok: false, error: message });
          }
          if (typeof req.destroy === "function") req.destroy();
          resolve(undefined);
        };
        req.on("data", (chunk) => {
          if (settled) return;
          size += chunk.length;
          if (size > limit) {
            abort(413, "Payload Too Large");
            return;
          }
          chunks.push(chunk);
        });
        req.on("end", () => {
          if (settled) return;
          settled = true;
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
          } catch {
            resolve({});
          }
        });
        req.on("error", () => abort(400, "Bad Request"));
      });

    const assertMethod = (req, res, allowed) => {
      if (!req || !req.method) return true;
      const m = String(req.method).toUpperCase();
      if (allowed.includes(m)) return true;
      res.writeHead(405, {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-cache, no-store, must-revalidate",
        Allow: allowed.join(", "),
      });
      res.end(JSON.stringify({ ok: false, error: "Method Not Allowed" }));
      return false;
    };

    // 1. GET /timeline
    const timelineRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/timeline`,
        method: "GET",
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["GET"])) return;
            const url = new URL(req.url, "http://127.0.0.1");
            const sid = url.searchParams.get("sessionId") || "default";
            const filter = url.searchParams.get("filter") || "all";
            const limit = parseInt(url.searchParams.get("limit") || "100", 10);
            const data = this.getEvents(sid, { filter, limit });
            jsonResponse(res, 200, { ok: true, sessionId: sid, ...data });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    // 2. GET /turn-card
    const turnCardRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/turn-card`,
        method: "GET",
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["GET"])) return;
            const url = new URL(req.url, "http://127.0.0.1");
            const sid = url.searchParams.get("sessionId") || "default";
            const tid = url.searchParams.get("turnId") || "active";
            const lang = url.searchParams.get("lang") || "en";
            let card = null;
            if (this.turnCardTracker && typeof this.turnCardTracker.buildTurnCard === "function") {
              card = this.turnCardTracker.buildTurnCard(sid, tid, { lang });
            }
            jsonResponse(res, 200, { ok: true, sessionId: sid, turnId: tid, card });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    // 3. POST /diff
    const diffRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/diff`,
        method: "POST",
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["POST"])) return;
            const parsed = await parseBody(req, res);
            if (parsed === undefined) return;
            const oldText = parsed.oldText || "";
            const newText = parsed.newText || "";
            const requested = typeof parsed.contextLines === "number" ? parsed.contextLines : 3;
            const contextLines = Math.min(200, Math.max(0, Math.trunc(requested)));
            const diffLines = generateDiffLines(oldText, newText);
            const hunks = groupHunks(diffLines, { contextLines });
            const diffText = formatUnifiedDiff(hunks, {
              oldFile: parsed.filename ? `a/${parsed.filename}` : "a/original",
              newFile: parsed.filename ? `b/${parsed.filename}` : "b/modified",
            });
            jsonResponse(res, 200, { ok: true, hunks, diffText, linesCount: diffLines.length });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    // 4. GET /learned-rules (#84)
    const learnedRulesRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/learned-rules`,
        method: "GET",
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["GET"])) return;
            const url = new URL(req.url, "http://127.0.0.1");
            const sid = url.searchParams.get("sessionId") || "default";
            const rules = (this.learner && typeof this.learner.getLearnedRules === "function")
              ? this.learner.getLearnedRules(sid)
              : [];
            jsonResponse(res, 200, { ok: true, sessionId: sid, rules });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    // 5. POST /learned-rules/revoke (#84)
    const revokeLearnedRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/learned-rules/revoke`,
        method: "POST",
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["POST"])) return;
            const body = await parseBody(req, res);
            if (body === undefined) return;
            const sid = body.sessionId || "default";
            const key = body.key || "";
            let revoked = false;
            if (this.learner && typeof this.learner.revoke === "function" && key) {
              revoked = this.learner.revoke(sid, key);
            }
            jsonResponse(res, 200, { ok: true, revoked, key });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    // 6. GET /mode (#116, #198)
    const modeRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/mode`,
        method: "GET",
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["GET"])) return;
            const mode = this.engine?.mode || this.engine?.sessionModes?.defaultMode || this.mode || "hybrid";
            jsonResponse(res, 200, { ok: true, mode, showToolbarBadge: this.showToolbarBadge !== false });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    // 7. GET & POST /rules (#49) - single exact registration per DSH webServer contract
    const rulesRoute = () =>
      webServer.register({
        kind: "exact",
        path: `${prefix}/rules`,
        methods: ["GET", "POST"],
        handler: async (req, res, peer) => {
          try {
            if (!assertAuth(req, res, peer)) return;
            if (!assertMethod(req, res, ["GET", "POST"])) return;
            if (req?.method && String(req.method).toUpperCase() === "POST") {
              const body = await parseBody(req, res);
              if (body === undefined) return;
              if (body.rules !== undefined) {
                const validRules = Array.isArray(body.rules) && body.rules.length > 0 &&
                  body.rules.every((rule) => rule && typeof rule === "object" && typeof rule.pattern === "string" && rule.pattern.length > 0);
                if (!validRules) {
                  jsonResponse(res, 400, { ok: false, error: "rules must be an array of objects with a non-empty string 'pattern'" });
                  return;
                }
              }
              if (body.whitelistPaths !== undefined) {
                const validPaths = Array.isArray(body.whitelistPaths) &&
                  body.whitelistPaths.every((item) => typeof item === "string" && item.trim().length > 0);
                if (!validPaths) {
                  jsonResponse(res, 400, { ok: false, error: "whitelistPaths must be an array of non-empty strings" });
                  return;
                }
              }
              if (Array.isArray(body.rules)) {
                this.customRules = body.rules;
                if (this.engine && typeof this.engine.setCustomRules === "function") {
                  this.engine.setCustomRules(this.customRules);
                }
              }
              if (Array.isArray(body.whitelistPaths)) {
                this.whitelistPaths = normalizeWhitelistPaths(body.whitelistPaths);
                if (this.engine && typeof this.engine.setWhitelistPaths === "function") {
                  this.engine.setWhitelistPaths(this.whitelistPaths);
                }
              }
            }
            jsonResponse(res, 200, { ok: true, rules: this.customRules, whitelistPaths: this.whitelistPaths });
          } catch (err) {
            jsonResponse(res, 500, { ok: false, error: String((err && err.message) || err) });
          }
        },
      });

    const routes = [timelineRoute, turnCardRoute, diffRoute, learnedRulesRoute, revokeLearnedRoute, modeRoute, rulesRoute];
    for (const r of routes) {
      if (typeof ctx.effect === "function") ctx.effect(r, `dsh-approval-gate: ${r.name}`);
      else r();
    }
  }
}
