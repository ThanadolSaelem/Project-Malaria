package io.malaria.iast;

import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Malaria Clean-Room Java Servlet IAST Runtime Sensor.
 * Drop into staging/UAT Tomcat, Jetty, or Spring Boot apps to stream runtime
 * security telemetry directly to Malaria's Control-Plane IAST endpoint.
 */
public class MalariaIastFilter implements Filter {
    private String endpointUrl;
    private String apiToken;
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private final ExecutorService pool = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "malaria-iast-sender");
        t.setDaemon(true);
        return t;
    });

    @Override
    public void init(FilterConfig cfg) {
        this.endpointUrl = System.getenv("MALARIA_IAST_URL");
        if (this.endpointUrl == null && cfg != null) {
            this.endpointUrl = cfg.getInitParameter("malariaIastUrl");
        }
        this.apiToken = System.getenv("MALARIA_IAST_TOKEN");
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {
        chain.doFilter(req, res);
        if (endpointUrl == null || endpointUrl.isEmpty()) return;
        if (!(req instanceof HttpServletRequest) || !(res instanceof HttpServletResponse)) return;

        HttpServletRequest hreq = (HttpServletRequest) req;
        HttpServletResponse hres = (HttpServletResponse) res;
        String route = hreq.getRequestURI();
        String method = hreq.getMethod();

        Collection<String> cookies = hres.getHeaders("Set-Cookie");
        if (cookies != null) {
            for (String ck : cookies) {
                String low = ck.toLowerCase();
                if (!low.contains("httponly") || !low.contains("samesite")) {
                    emit(route, method, "insecure-cookie", "low", "Set-Cookie",
                         ck.split("=", 2)[0], "Runtime Java Set-Cookie lacks HttpOnly/SameSite on " + method + " " + route);
                }
            }
        }
        String acao = hres.getHeader("Access-Control-Allow-Origin");
        String acac = hres.getHeader("Access-Control-Allow-Credentials");
        if (acao != null && "true".equalsIgnoreCase(acac) && ("*".equals(acao) || acao.equals(hreq.getHeader("Origin")))) {
            emit(route, method, "cors-misconfiguration", "high", "CORS-Response",
                 "Origin", "Runtime CORS reflection with credentials on " + method + " " + route);
        }
    }

    public void emit(String route, String method, String vulnClass, String severity, String sink, String param, String evidence) {
        String key = vulnClass + "|" + route + "|" + sink + "|" + param;
        if (!seen.add(key)) return;
        final String json = String.format(
            "{\"runtime\":\"java\",\"route\":\"%s\",\"method\":\"%s\",\"vulnclass\":\"%s\",\"severity\":\"%s\",\"sink\":\"%s\",\"parameter\":\"%s\",\"evidence\":\"%s\",\"sanitized\":false}",
            esc(route), esc(method), esc(vulnClass), esc(severity), esc(sink), esc(param), esc(evidence)
        );
        pool.submit(() -> {
            try {
                HttpURLConnection conn = (HttpURLConnection) new URL(endpointUrl).openConnection();
                conn.setRequestMethod("POST");
                conn.setConnectTimeout(2500);
                conn.setReadTimeout(2500);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");
                if (apiToken != null && !apiToken.isEmpty()) {
                    conn.setRequestProperty("Authorization", "Bearer " + apiToken);
                }
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(json.getBytes(StandardCharsets.UTF_8));
                }
                conn.getResponseCode();
                conn.disconnect();
            } catch (Exception ignored) {}
        });
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ");
    }

    @Override
    public void destroy() {
        pool.shutdownNow();
    }
}
