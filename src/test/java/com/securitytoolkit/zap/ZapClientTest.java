package com.securitytoolkit.zap;

import com.securitytoolkit.owasp.OwaspCategory;
import com.securitytoolkit.owasp.SecurityFinding;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class ZapClientTest {

    @SuppressWarnings("unchecked")
    @Test
    void parsesZapAlerts() throws Exception {
        HttpClient mockClient = mock(HttpClient.class);

        // Spider start response
        HttpResponse<String> spiderStartResp = mockJsonResponse("{\"scan\":\"1\"}");
        // Spider status response
        HttpResponse<String> spiderStatusResp = mockJsonResponse("{\"status\":\"100\"}");
        // Active scan start response
        HttpResponse<String> ascanStartResp = mockJsonResponse("{\"scan\":\"2\"}");
        // Active scan status response
        HttpResponse<String> ascanStatusResp = mockJsonResponse("{\"status\":\"100\"}");
        // Alerts response
        String alertsJson = """
                {
                  "alerts": [
                    {
                      "alert": "SQL Injection",
                      "risk": "High",
                      "description": "SQL injection detected",
                      "evidence": "' OR '1'='1",
                      "solution": "Use parameterized queries",
                      "url": "https://example.com/search",
                      "cweid": "89"
                    },
                    {
                      "alert": "Missing Security Header",
                      "risk": "Medium",
                      "description": "X-Frame-Options missing",
                      "evidence": "",
                      "solution": "Add X-Frame-Options header",
                      "url": "https://example.com",
                      "cweid": "200"
                    }
                  ]
                }
                """;
        HttpResponse<String> alertsResp = mockJsonResponse(alertsJson);

        when(mockClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(spiderStartResp)
                .thenReturn(spiderStatusResp)
                .thenReturn(ascanStartResp)
                .thenReturn(ascanStatusResp)
                .thenReturn(alertsResp);

        ZapConfig config = ZapConfig.builder()
                .zapBaseUrl("http://localhost:8080")
                .apiKey("testkey")
                .pollIntervalMs(10) // Fast polling for tests
                .build();

        ZapClient client = new ZapClient(config, mockClient);
        List<SecurityFinding> findings = client.runFullScan("https://example.com");

        assertEquals(2, findings.size());

        SecurityFinding sqliFinding = findings.get(0);
        assertEquals("SQL Injection", sqliFinding.getTitle());
        assertEquals(OwaspCategory.A03_INJECTION, sqliFinding.getCategory());

        SecurityFinding headerFinding = findings.get(1);
        assertEquals("Missing Security Header", headerFinding.getTitle());
        assertEquals(OwaspCategory.A05_SECURITY_MISCONFIGURATION, headerFinding.getCategory());
    }

    @Test
    void zapConfigDefaults() {
        ZapConfig config = ZapConfig.builder().build();
        assertEquals("http://localhost:8080", config.getZapBaseUrl());
        assertEquals("", config.getApiKey());
        assertEquals(2000, config.getPollIntervalMs());
        assertEquals(300_000, config.getTimeoutMs());
    }

    @Test
    void zapConfigCustomValues() {
        ZapConfig config = ZapConfig.builder()
                .zapBaseUrl("http://zap:9090")
                .apiKey("secret")
                .pollIntervalMs(5000)
                .timeoutMs(600_000)
                .build();

        assertEquals("http://zap:9090", config.getZapBaseUrl());
        assertEquals("secret", config.getApiKey());
        assertEquals(5000, config.getPollIntervalMs());
        assertEquals(600_000, config.getTimeoutMs());
    }

    @SuppressWarnings("unchecked")
    private HttpResponse<String> mockJsonResponse(String json) {
        HttpResponse<String> resp = mock(HttpResponse.class);
        when(resp.body()).thenReturn(json);
        when(resp.headers()).thenReturn(HttpHeaders.of(Map.of(), (k, v) -> true));
        return resp;
    }
}
