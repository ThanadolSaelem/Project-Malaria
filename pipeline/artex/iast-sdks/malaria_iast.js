/**
 * Malaria Clean-Room Node.js / Express IAST Runtime Sensor.
 * Attach via: app.use(createMalariaIastMiddleware({ endpointUrl: process.env.MALARIA_IAST_URL }))
 */
export function createMalariaIastMiddleware(opts = {}) {
  const endpointUrl = String(opts.endpointUrl || process.env.MALARIA_IAST_URL || "").trim();
  const apiToken = String(opts.apiToken || process.env.MALARIA_IAST_TOKEN || "").trim();
  const service = String(opts.serviceName || "nodejs-app");
  const seen = new Set();

  function emit(event) {
    if (!endpointUrl) return;
    const key = `${event.vulnclass}|${event.route}|${event.sink}|${event.parameter}`;
    if (seen.has(key)) return;
    seen.add(key);
    const headers = { "Content-Type": "application/json" };
    if (apiToken) headers["Authorization"] = `Bearer ${apiToken}`;
    fetch(endpointUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({ runtime: "nodejs", service, ...event }),
      signal: AbortSignal.timeout(3000),
    }).catch(() => {});
  }

  function middleware(req, res, next) {
    const route = req.originalUrl || req.url || "/";
    const method = req.method || "GET";
    res.on("finish", () => {
      const setCookies = res.getHeader("set-cookie");
      const list = Array.isArray(setCookies) ? setCookies : setCookies ? [String(setCookies)] : [];
      for (const ck of list) {
        const low = ck.toLowerCase();
        if (!low.includes("httponly") || !low.includes("samesite")) {
          emit({
            route,
            method,
            vulnclass: "insecure-cookie",
            severity: "low",
            sink: "Set-Cookie",
            parameter: ck.split("=")[0],
            evidence: `Runtime Set-Cookie on ${method} ${route} missing HttpOnly/SameSite: ${ck.slice(0, 120)}`,
            sanitized: false,
          });
        }
      }
      const acao = String(res.getHeader("access-control-allow-origin") || "");
      const acac = String(res.getHeader("access-control-allow-credentials") || "").toLowerCase();
      if (acao && acac === "true" && (acao === "*" || acao === req.headers.origin)) {
        emit({
          route,
          method,
          vulnclass: "cors-misconfiguration",
          severity: "high",
          sink: "CORS-Response",
          parameter: "Origin",
          evidence: `Runtime CORS reflection on ${method} ${route}: ACAO=${acao} ACAC=true`,
          sanitized: false,
        });
      }
    });
    req.malariaReportSink = (sink, vulnclass, parameter, evidence, severity = "high", sanitized = false) => {
      emit({
        route,
        method,
        vulnclass,
        severity,
        sink,
        parameter,
        evidence: String(evidence || "").slice(0, 500),
        stack_trace: new Error().stack?.slice(0, 800) || "",
        sanitized,
      });
    };
    next();
  }

  middleware.emit = emit;
  return middleware;
}
