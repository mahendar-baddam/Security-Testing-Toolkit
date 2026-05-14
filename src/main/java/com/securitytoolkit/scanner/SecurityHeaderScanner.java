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
import java.util.Map;

/**
 * Checks HTTP response headers for security best practices.
 * Maps to A05 (Security Misconfiguration) in OWASP Top 10.
 */
public class SecurityHeaderScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(SecurityHeaderScanner.class);

    private static final Map<String, String> REQUIRED_HEADERS = Map.of(
            "Strict-Transport-Security", "Enforce HTTPS via HSTS",
            "X-Content-Type-Options", "Prevent MIME-type sniffing",
            "X-Frame-Options", "Prevent clickjacking",
            "Content-Security-Policy", "Prevent XSS and data injection",
            "X-XSS-Protection", "Enable browser XSS filter",
            "Referrer-Policy", "Control referrer information leakage",
            "Permissions-Policy", "Restrict browser feature access"
    );

    private static final Map<String, String> DANGEROUS_HEADERS = Map.of(
            "Server", "Server version disclosure",
            "X-Powered-By", "Technology stack disclosure",
            "X-AspNet-Version", "ASP.NET version disclosure"
    );

    private final HttpClient httpClient;

    public SecurityHeaderScanner() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    // Visible for testing
    SecurityHeaderScanner(HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    @Override
    public String getName() {
        return "Security Header Scanner";
    }

    @Override
    public List<SecurityFinding> scan(String targetUrl) {
        List<SecurityFinding> findings = new ArrayList<>();
        log.info("Starting security header scan for: {}", targetUrl);

        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(targetUrl))
                    .timeout(Duration.ofSeconds(15))
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request,
                    HttpResponse.BodyHandlers.ofString());

            var headers = response.headers();

            // Check for missing security headers
            for (var entry : REQUIRED_HEADERS.entrySet()) {
                String headerName = entry.getKey();
                String purpose = entry.getValue();

                if (headers.firstValue(headerName).isEmpty()) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A05_SECURITY_MISCONFIGURATION,
                            Severity.MEDIUM,
                            "Missing Security Header: " + headerName,
                            "The response does not include the " + headerName + " header. Purpose: " + purpose,
                            "Header '" + headerName + "' not found in response",
                            "Add the " + headerName + " header to all HTTP responses.",
                            targetUrl
                    ));
                }
            }

            // Check for information disclosure headers
            for (var entry : DANGEROUS_HEADERS.entrySet()) {
                String headerName = entry.getKey();
                String risk = entry.getValue();
                var value = headers.firstValue(headerName);

                if (value.isPresent()) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A05_SECURITY_MISCONFIGURATION,
                            Severity.LOW,
                            "Information Disclosure: " + headerName,
                            risk + ". Value: " + value.get(),
                            headerName + ": " + value.get(),
                            "Remove or suppress the " + headerName + " header in production.",
                            targetUrl
                    ));
                }
            }

            // Check cookie security flags
            var setCookies = headers.allValues("Set-Cookie");
            for (String cookie : setCookies) {
                if (!cookie.toLowerCase().contains("httponly")) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A07_AUTH_FAILURES,
                            Severity.MEDIUM,
                            "Cookie Missing HttpOnly Flag",
                            "A cookie is set without the HttpOnly flag, making it accessible to JavaScript.",
                            cookie,
                            "Add the HttpOnly flag to all session cookies.",
                            targetUrl
                    ));
                }
                if (!cookie.toLowerCase().contains("secure")) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                            Severity.MEDIUM,
                            "Cookie Missing Secure Flag",
                            "A cookie is set without the Secure flag, allowing transmission over HTTP.",
                            cookie,
                            "Add the Secure flag to all cookies.",
                            targetUrl
                    ));
                }
                if (!cookie.toLowerCase().contains("samesite")) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
                            Severity.LOW,
                            "Cookie Missing SameSite Attribute",
                            "A cookie is set without the SameSite attribute, potentially vulnerable to CSRF.",
                            cookie,
                            "Set SameSite=Strict or SameSite=Lax on cookies.",
                            targetUrl
                    ));
                }
            }

            log.info("Security header scan complete. {} findings.", findings.size());

        } catch (IOException | InterruptedException e) {
            log.error("Error scanning {}: {}", targetUrl, e.getMessage());
            Thread.currentThread().interrupt();
        }

        return findings;
    }
}
