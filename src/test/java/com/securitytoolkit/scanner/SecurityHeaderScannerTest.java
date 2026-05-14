package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.OwaspCategory;
import com.securitytoolkit.owasp.SecurityFinding;
import com.securitytoolkit.owasp.Severity;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class SecurityHeaderScannerTest {

    @SuppressWarnings("unchecked")
    @Test
    void detectsMissingSecurityHeaders() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);
        HttpResponse<String> mockResponse = mock(HttpResponse.class);

        // Return empty headers (no security headers present)
        HttpHeaders headers = HttpHeaders.of(Map.of(), (k, v) -> true);
        when(mockResponse.headers()).thenReturn(headers);
        when(mockResponse.body()).thenReturn("<html></html>");
        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        SecurityHeaderScanner scanner = new SecurityHeaderScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        // Should find missing headers
        assertTrue(findings.size() >= 7, "Should detect at least 7 missing security headers");
        assertTrue(findings.stream()
                .allMatch(f -> f.getCategory() == OwaspCategory.A05_SECURITY_MISCONFIGURATION
                        || f.getCategory() == OwaspCategory.A07_AUTH_FAILURES
                        || f.getCategory() == OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES
                        || f.getCategory() == OwaspCategory.A01_BROKEN_ACCESS_CONTROL));
    }

    @SuppressWarnings("unchecked")
    @Test
    void detectsInformationDisclosureHeaders() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);
        HttpResponse<String> mockResponse = mock(HttpResponse.class);

        // Include all required headers but also dangerous ones
        HttpHeaders headers = HttpHeaders.of(Map.of(
                "Strict-Transport-Security", List.of("max-age=31536000"),
                "X-Content-Type-Options", List.of("nosniff"),
                "X-Frame-Options", List.of("DENY"),
                "Content-Security-Policy", List.of("default-src 'self'"),
                "X-XSS-Protection", List.of("1; mode=block"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("camera=()"),
                "Server", List.of("Apache/2.4.51"),
                "X-Powered-By", List.of("PHP/8.1")
        ), (k, v) -> true);

        when(mockResponse.headers()).thenReturn(headers);
        when(mockResponse.body()).thenReturn("<html></html>");
        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        SecurityHeaderScanner scanner = new SecurityHeaderScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        // Should find the info disclosure headers
        long disclosureFindings = findings.stream()
                .filter(f -> f.getTitle().contains("Information Disclosure"))
                .count();
        assertEquals(2, disclosureFindings, "Should detect Server and X-Powered-By disclosure");
    }

    @SuppressWarnings("unchecked")
    @Test
    void detectsInsecureCookies() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);
        HttpResponse<String> mockResponse = mock(HttpResponse.class);

        // Minimal headers with an insecure cookie
        HttpHeaders headers = HttpHeaders.of(Map.of(
                "Strict-Transport-Security", List.of("max-age=31536000"),
                "X-Content-Type-Options", List.of("nosniff"),
                "X-Frame-Options", List.of("DENY"),
                "Content-Security-Policy", List.of("default-src 'self'"),
                "X-XSS-Protection", List.of("1; mode=block"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("camera=()"),
                "Set-Cookie", List.of("session=abc123; Path=/")
        ), (k, v) -> true);

        when(mockResponse.headers()).thenReturn(headers);
        when(mockResponse.body()).thenReturn("<html></html>");
        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(mockResponse);

        SecurityHeaderScanner scanner = new SecurityHeaderScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        // Should detect missing HttpOnly, Secure, and SameSite
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("HttpOnly")));
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("Secure")));
        assertTrue(findings.stream().anyMatch(f -> f.getTitle().contains("SameSite")));
    }

    @Test
    void scannerNameIsCorrect() {
        SecurityHeaderScanner scanner = new SecurityHeaderScanner();
        assertEquals("Security Header Scanner", scanner.getName());
    }
}
