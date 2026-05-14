package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.*;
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

/**
 * Detects broken access control issues by probing common sensitive paths.
 * Maps to A01 (Broken Access Control) in OWASP Top 10.
 */
public class AccessControlScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(AccessControlScanner.class);

    private static final List<String> SENSITIVE_PATHS = List.of(
            "/admin", "/admin/", "/administrator",
            "/.env", "/.git/config", "/.git/HEAD",
            "/wp-admin", "/wp-login.php",
            "/phpmyadmin", "/phpinfo.php",
            "/server-status", "/server-info",
            "/api/v1/users", "/api/admin",
            "/backup", "/backup.sql", "/database.sql",
            "/config.yml", "/config.json", "/application.properties",
            "/actuator", "/actuator/env", "/actuator/health",
            "/swagger-ui.html", "/api-docs",
            "/.htaccess", "/web.config",
            "/robots.txt", "/sitemap.xml",
            "/crossdomain.xml", "/clientaccesspolicy.xml"
    );

    private final HttpClient httpClient;

    public AccessControlScanner() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER) // Don't follow redirects — we want to see the raw response
                .build();
    }

    // Visible for testing
    AccessControlScanner(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() {
        return "Access Control Scanner";
    }

    @Override
    public List<SecurityFinding> scan(String targetUrl) {
        List<SecurityFinding> findings = new ArrayList<>();
        log.info("Starting access control scan for: {}", targetUrl);

        String baseUrl = normalizeBaseUrl(targetUrl);

        for (String path : SENSITIVE_PATHS) {
            try {
                String testUrl = baseUrl + path;
                HttpRequest request = HttpRequest.newBuilder()
                        .uri(URI.create(testUrl))
                        .timeout(Duration.ofSeconds(10))
                        .GET()
                        .build();

                HttpResponse<String> response = httpClient.send(request,
                        HttpResponse.BodyHandlers.ofString());

                int status = response.statusCode();

                if (status == 200) {
                    Severity severity = categorizeSeverity(path);
                    findings.add(new SecurityFinding(
                            OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
                            severity,
                            "Accessible Sensitive Path: " + path,
                            "The path " + path + " returned HTTP 200 and may expose sensitive data or functionality.",
                            "HTTP " + status + " for " + testUrl,
                            "Restrict access to this path with authentication and authorization. " +
                                    "Remove unnecessary files from production.",
                            testUrl
                    ));
                } else if (status == 403) {
                    // Path exists but is forbidden — informational
                    findings.add(new SecurityFinding(
                            OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
                            Severity.INFORMATIONAL,
                            "Forbidden Path Detected: " + path,
                            "The path " + path + " exists but returns 403. Verify it should be exposed.",
                            "HTTP " + status + " for " + testUrl,
                            "Consider returning 404 instead of 403 to avoid path enumeration.",
                            testUrl
                    ));
                }

            } catch (IOException | InterruptedException e) {
                log.debug("Error probing {}: {}", path, e.getMessage());
                Thread.currentThread().interrupt();
            }
        }

        log.info("Access control scan complete. {} findings.", findings.size());
        return findings;
    }

    private String normalizeBaseUrl(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private Severity categorizeSeverity(String path) {
        if (path.contains(".env") || path.contains(".git") || path.contains("backup") ||
            path.contains(".sql") || path.contains("config") || path.contains("actuator/env")) {
            return Severity.CRITICAL;
        }
        if (path.contains("admin") || path.contains("phpmyadmin") || path.contains("phpinfo")) {
            return Severity.HIGH;
        }
        return Severity.MEDIUM;
    }
}
