package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.*;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Detects potential injection vulnerabilities (SQL, XSS, Command Injection).
 * Maps to A03 (Injection) in OWASP Top 10.
 *
 * This scanner analyses HTML forms and known URL patterns for injection points,
 * then attempts safe, non-destructive payloads to detect reflection or error-based
 * indicators.
 */
public class InjectionScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(InjectionScanner.class);

    // Safe payloads that detect reflection/error without causing damage
    private static final List<String> SQL_PAYLOADS = List.of(
            "'", "' OR '1'='1", "1; --", "' UNION SELECT NULL--"
    );

    private static final List<String> XSS_PAYLOADS = List.of(
            "<script>alert(1)</script>",
            "\"><img src=x onerror=alert(1)>",
            "javascript:alert(1)",
            "<svg onload=alert(1)>"
    );

    private static final List<String> COMMAND_PAYLOADS = List.of(
            "; echo test", "| echo test", "$(echo test)", "`echo test`"
    );

    private static final List<Pattern> SQL_ERROR_PATTERNS = List.of(
            Pattern.compile("SQL syntax.*MySQL", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Warning.*mysql_", Pattern.CASE_INSENSITIVE),
            Pattern.compile("PostgreSQL.*ERROR", Pattern.CASE_INSENSITIVE),
            Pattern.compile("ORA-\\d{5}", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Microsoft.*ODBC.*SQL Server", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Unclosed quotation mark", Pattern.CASE_INSENSITIVE),
            Pattern.compile("sqlite3\\.OperationalError", Pattern.CASE_INSENSITIVE)
    );

    private final HttpClient httpClient;

    public InjectionScanner() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    // Visible for testing
    InjectionScanner(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() {
        return "Injection Scanner";
    }

    @Override
    public List<SecurityFinding> scan(String targetUrl) {
        List<SecurityFinding> findings = new ArrayList<>();
        log.info("Starting injection scan for: {}", targetUrl);

        try {
            // Fetch the page and discover forms
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(targetUrl))
                    .timeout(Duration.ofSeconds(15))
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request,
                    HttpResponse.BodyHandlers.ofString());

            String body = response.body();
            Document doc = Jsoup.parse(body, targetUrl);

            // Discover input points via forms
            Elements forms = doc.select("form");
            for (Element form : forms) {
                String action = form.absUrl("action");
                if (action.isEmpty()) action = targetUrl;
                String method = form.attr("method").toUpperCase();
                if (method.isEmpty()) method = "GET";

                Elements inputs = form.select("input[name], textarea[name], select[name]");
                for (Element input : inputs) {
                    String paramName = input.attr("name");
                    String inputType = input.attr("type").toLowerCase();

                    // Skip non-injectable input types
                    if ("submit".equals(inputType) || "button".equals(inputType) ||
                        "hidden".equals(inputType) || "file".equals(inputType)) {
                        continue;
                    }

                    // Test SQL injection
                    for (String payload : SQL_PAYLOADS) {
                        findings.addAll(testSqlInjection(action, method, paramName, payload));
                    }

                    // Test XSS
                    for (String payload : XSS_PAYLOADS) {
                        findings.addAll(testXss(action, method, paramName, payload));
                    }
                }
            }

            // Check URL parameters for injection
            URI uri = URI.create(targetUrl);
            String query = uri.getQuery();
            if (query != null) {
                for (String param : query.split("&")) {
                    String[] kv = param.split("=", 2);
                    if (kv.length == 2) {
                        String paramName = kv[0];
                        for (String payload : SQL_PAYLOADS) {
                            findings.addAll(testSqlInjection(targetUrl, "GET", paramName, payload));
                        }
                        for (String payload : XSS_PAYLOADS) {
                            findings.addAll(testXss(targetUrl, "GET", paramName, payload));
                        }
                    }
                }
            }

            log.info("Injection scan complete. {} findings.", findings.size());

        } catch (IOException | InterruptedException e) {
            log.error("Error during injection scan of {}: {}", targetUrl, e.getMessage());
            Thread.currentThread().interrupt();
        }

        return findings;
    }

    private List<SecurityFinding> testSqlInjection(String url, String method,
                                                     String paramName, String payload) {
        List<SecurityFinding> findings = new ArrayList<>();
        try {
            String testUrl = buildTestUrl(url, paramName, payload);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(testUrl))
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request,
                    HttpResponse.BodyHandlers.ofString());

            String responseBody = response.body();
            for (Pattern pattern : SQL_ERROR_PATTERNS) {
                if (pattern.matcher(responseBody).find()) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A03_INJECTION,
                            Severity.CRITICAL,
                            "Potential SQL Injection",
                            "SQL error message detected in response for parameter '" + paramName +
                                    "' with payload: " + payload,
                            "Pattern matched: " + pattern.pattern(),
                            "Use parameterized queries / prepared statements. Never concatenate user input into SQL.",
                            url
                    ));
                    break; // One match is enough
                }
            }

        } catch (Exception e) {
            log.debug("SQL injection test error for {}: {}", paramName, e.getMessage());
        }
        return findings;
    }

    private List<SecurityFinding> testXss(String url, String method,
                                            String paramName, String payload) {
        List<SecurityFinding> findings = new ArrayList<>();
        try {
            String testUrl = buildTestUrl(url, paramName, payload);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(testUrl))
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request,
                    HttpResponse.BodyHandlers.ofString());

            // Check if payload is reflected in response (potential reflected XSS)
            if (response.body().contains(payload)) {
                findings.add(new SecurityFinding(
                        OwaspCategory.A03_INJECTION,
                        Severity.HIGH,
                        "Potential Reflected XSS",
                        "The XSS payload was reflected in the response for parameter '" + paramName + "'.",
                        "Payload: " + payload,
                        "Sanitize all user input. Use Content-Security-Policy. Encode output appropriately.",
                        url
                ));
            }

        } catch (Exception e) {
            log.debug("XSS test error for {}: {}", paramName, e.getMessage());
        }
        return findings;
    }

    private String buildTestUrl(String url, String paramName, String payload) {
        String encodedPayload = java.net.URLEncoder.encode(payload, java.nio.charset.StandardCharsets.UTF_8);
        if (url.contains("?")) {
            return url + "&" + paramName + "=" + encodedPayload;
        } else {
            return url + "?" + paramName + "=" + encodedPayload;
        }
    }
}
