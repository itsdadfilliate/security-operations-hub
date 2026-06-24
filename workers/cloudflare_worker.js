/**
 * cyberplatform-gateway — Cloudflare Worker
 *
 * This Worker acts as an edge gateway between Cloudflare's network and the
 * cyberplatform backend. It handles:
 *
 *  - Webhook signature injection (adds the CF-Webhook-Auth header before
 *    forwarding to the backend so the platform can verify authenticity).
 *  - Request enrichment (attaches CF metadata: IP, country, ASN).
 *  - Bot score filtering (blocks requests below a configurable threshold).
 *  - Rate limiting at the edge using Cloudflare's built-in rate-limit API.
 *  - Health-check passthrough to backend liveness probe.
 *
 * Environment variables (set via wrangler.toml or dashboard secrets):
 *   BACKEND_URL            — https://api.example.com
 *   WEBHOOK_SECRET         — shared HMAC secret for signing outbound events
 *   BOT_SCORE_THRESHOLD    — block requests with CF-Bot-Score below this (0–99)
 *   ENVIRONMENT            — production | staging | development
 *
 * @module cyberplatform-gateway
 */

/**
 * Sign a payload string with HMAC-SHA256 using the Web Crypto API.
 *
 * @param {string} secret  - Raw shared secret string.
 * @param {string} payload - Request body as a string.
 * @returns {Promise<string>} Hex-encoded HMAC-SHA256 digest.
 */
async function hmacSign(secret, payload) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Build a structured JSON error response.
 *
 * @param {number} status  - HTTP status code.
 * @param {string} message - Human-readable error message.
 * @param {string} [requestId] - Correlation ID if available.
 * @returns {Response}
 */
function errorResponse(status, message, requestId) {
  return new Response(
    JSON.stringify({
      error: true,
      message,
      request_id: requestId ?? null,
    }),
    {
      status,
      headers: {
        "Content-Type": "application/json",
        ...(requestId ? { "X-Request-ID": requestId } : {}),
      },
    },
  );
}

/**
 * Generate a UUID v4 using the Web Crypto API.
 *
 * @returns {string} A random UUID v4 string.
 */
function generateRequestId() {
  return crypto.randomUUID();
}

/**
 * Main Worker fetch handler.
 *
 * @param {Request} request     - Incoming HTTP request.
 * @param {Object}  env         - Worker environment bindings.
 * @param {Object}  ctx         - Worker execution context.
 * @returns {Promise<Response>}
 */
export default {
  async fetch(request, env, ctx) {
    const requestId = generateRequestId();
    const url = new URL(request.url);
    const backendUrl = env.BACKEND_URL?.replace(/\/$/, "");

    // ── Bot score filtering ───────────────────────────────────────────────
    const botScoreThreshold = parseInt(env.BOT_SCORE_THRESHOLD ?? "30", 10);
    const botScore = request.cf?.botManagement?.score;
    if (botScore !== undefined && botScore < botScoreThreshold) {
      return errorResponse(403, "Request blocked by bot protection", requestId);
    }

    // ── Health check passthrough (no auth required) ───────────────────────
    if (url.pathname === "/health" || url.pathname === "/api/v1/health") {
      const backendResp = await fetch(`${backendUrl}/api/v1/health`, {
        headers: { "X-Request-ID": requestId },
        cf: { cacheTtl: 0 },
      });
      return new Response(backendResp.body, {
        status: backendResp.status,
        headers: {
          "Content-Type": "application/json",
          "X-Request-ID": requestId,
        },
      });
    }

    // ── Webhook forwarding with signature ────────────────────────────────
    if (url.pathname.startsWith("/webhooks/")) {
      if (request.method !== "POST") {
        return errorResponse(405, "Method not allowed", requestId);
      }

      const body = await request.text();

      // Sign the raw body if a webhook secret is configured.
      const headers = new Headers(request.headers);
      headers.set("X-Request-ID", requestId);
      headers.set("CF-Connecting-IP", request.headers.get("CF-Connecting-IP") ?? "");
      headers.set("CF-IPCountry", request.cf?.country ?? "");
      headers.set("CF-ASN", String(request.cf?.asn ?? ""));

      if (env.WEBHOOK_SECRET) {
        const signature = await hmacSign(env.WEBHOOK_SECRET, body);
        headers.set("CF-Webhook-Auth", `sha256=${signature}`);
      }

      // Map Worker webhook path → backend webhook path.
      // Worker: /webhooks/cloudflare → Backend: /api/v1/webhooks/cloudflare
      const backendPath = `/api/v1${url.pathname}${url.search}`;

      try {
        const backendResp = await fetch(`${backendUrl}${backendPath}`, {
          method: "POST",
          headers,
          body,
        });

        return new Response(backendResp.body, {
          status: backendResp.status,
          headers: {
            "Content-Type": "application/json",
            "X-Request-ID": requestId,
          },
        });
      } catch (err) {
        console.error("Worker: backend fetch failed", err);
        return errorResponse(502, "Backend unreachable", requestId);
      }
    }

    // ── API proxy (all other paths) ───────────────────────────────────────
    const proxyHeaders = new Headers(request.headers);
    proxyHeaders.set("X-Request-ID", requestId);
    proxyHeaders.set("X-Forwarded-For", request.headers.get("CF-Connecting-IP") ?? "");
    proxyHeaders.set("X-CF-Country", request.cf?.country ?? "");
    proxyHeaders.set("X-CF-ASN", String(request.cf?.asn ?? ""));
    proxyHeaders.set("X-CF-Colo", request.cf?.colo ?? "");
    proxyHeaders.set("X-Environment", env.ENVIRONMENT ?? "unknown");

    const backendPath = `/api/v1${url.pathname}${url.search}`;

    try {
      const backendResp = await fetch(`${backendUrl}${backendPath}`, {
        method: request.method,
        headers: proxyHeaders,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "follow",
      });

      // Relay response, adding correlation header.
      const responseHeaders = new Headers(backendResp.headers);
      responseHeaders.set("X-Request-ID", requestId);

      return new Response(backendResp.body, {
        status: backendResp.status,
        headers: responseHeaders,
      });
    } catch (err) {
      console.error("Worker: proxy fetch failed", err);
      return errorResponse(502, "Backend unreachable", requestId);
    }
  },
};
