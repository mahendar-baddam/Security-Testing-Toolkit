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

class InjectionScannerTest {

    @SuppressWarnings("unchecked")
    @Test
    void detectsSqlErrorInResponse() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);
        HttpResponse<String> mockResponse = mock(HttpResponse.class);

        // Initial page with a form
        String formHtml = "<html><body>" +
                "<form action='https://example.com/search' method='GET'>" +
                "<input name='q' type='text'/>" +
                "<input type='submit'/>" +
                "</form></body></html>";

        // First call returns the page, subsequent calls return SQL error
        HttpResponse<String> formResponse = mock(HttpResponse.class);
        when(formResponse.body()).thenReturn(formHtml);
        when(formResponse.headers()).thenReturn(HttpHeaders.of(Map.of(), (k, v) -> true));

        HttpResponse<String> errorResponse = mock(HttpResponse.class);
        when(errorResponse.body()).thenReturn("Error: You have an error in your SQL syntax near MySQL");
        when(errorResponse.headers()).thenReturn(HttpHeaders.of(Map.of(), (k, v) -> true));

        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(formResponse)
                .thenReturn(errorResponse) // SQL payload 1
                .thenReturn(errorResponse) // SQL payload 2
                .thenReturn(errorResponse) // SQL payload 3
                .thenReturn(errorResponse) // SQL payload 4
                .thenReturn(mock(HttpResponse.class)); // XSS payloads (empty body)

        // Make remaining mocks return empty body
        HttpResponse<String> emptyResponse = mock(HttpResponse.class);
        when(emptyResponse.body()).thenReturn("");
        when(emptyResponse.headers()).thenReturn(HttpHeaders.of(Map.of(), (k, v) -> true));

        InjectionScanner scanner = new InjectionScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == OwaspCategory.A03_INJECTION &&
                f.getTitle().contains("SQL Injection")));
    }

    @SuppressWarnings("unchecked")
    @Test
    void detectsReflectedXss() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);

        // Page with form
        String formHtml = "<html><body>" +
                "<form action='https://example.com/search' method='GET'>" +
                "<input name='q' type='text'/>" +
                "</form></body></html>";

        HttpResponse<String> formResponse = mock(HttpResponse.class);
        when(formResponse.body()).thenReturn(formHtml);
        when(formResponse.headers()).thenReturn(HttpHeaders.of(Map.of(), (k, v) -> true));

        // SQL payloads return no errors
        HttpResponse<String> safeResponse = mock(HttpResponse.class);
        when(safeResponse.body()).thenReturn("No results found");

        // XSS payload is reflected
        HttpResponse<String> xssResponse = mock(HttpResponse.class);
        when(xssResponse.body()).thenReturn("Results for: <script>alert(1)</script>");

        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(formResponse)
                .thenReturn(safeResponse)  // SQL payload 1
                .thenReturn(safeResponse)  // SQL payload 2
                .thenReturn(safeResponse)  // SQL payload 3
                .thenReturn(safeResponse)  // SQL payload 4
                .thenReturn(xssResponse);  // XSS payload 1

        InjectionScanner scanner = new InjectionScanner(mockClient);
        List<SecurityFinding> findings = scanner.scan("https://example.com");

        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == OwaspCategory.A03_INJECTION &&
                f.getTitle().contains("XSS")));
    }

    @Test
    void scannerNameIsCorrect() {
        InjectionScanner scanner = new InjectionScanner();
        assertEquals("Injection Scanner", scanner.getName());
    }
}
