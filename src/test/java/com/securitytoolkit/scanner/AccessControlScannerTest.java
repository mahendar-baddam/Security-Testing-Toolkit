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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class AccessControlScannerTest {

    @SuppressWarnings("unchecked")
    @Test
    void detectsAccessibleSensitivePaths() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);
        HttpResponse<String> response200 = mock(HttpResponse.class);
        when(response200.statusCode()).thenReturn(200);
        when(response200.body()).thenReturn("Admin Panel");

        HttpResponse<String> response404 = mock(HttpResponse.class);
        when(response404.statusCode()).thenReturn(404);
        when(response404.body()).thenReturn("Not Found");

        // Return 200 for first request, 404 for rest
        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(response200)  // /admin
                .thenReturn(response404); // everything else

        AccessControlScanner scanner = new AccessControlScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == OwaspCategory.A01_BROKEN_ACCESS_CONTROL &&
                f.getTitle().contains("/admin")));
    }

    @SuppressWarnings("unchecked")
    @Test
    void detectsForbiddenPaths() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);
        HttpResponse<String> response403 = mock(HttpResponse.class);
        when(response403.statusCode()).thenReturn(403);
        when(response403.body()).thenReturn("Forbidden");

        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(response403);

        AccessControlScanner scanner = new AccessControlScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        // All paths should return informational findings for 403
        assertTrue(findings.stream().allMatch(f ->
                f.getSeverity() == Severity.INFORMATIONAL));
    }

    @Test
    void scannerNameIsCorrect() {
        AccessControlScanner scanner = new AccessControlScanner();
        assertEquals("Access Control Scanner", scanner.getName());
    }
}
