package com.securitytoolkit.zap;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
 * Client for the OWASP ZAP REST API.
 * Supports spider, active scan, and alert retrieval.
 */
public class ZapClient {

    private static final Logger log = LoggerFactory.getLogger(ZapClient.class);
    private static final ObjectMapper mapper = new ObjectMapper();

    private final ZapConfig config;
    private final HttpClient httpClient;

    public ZapClient(ZapConfig config) {
        this.config = config;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    // Visible for testing
    ZapClient(ZapConfig config, HttpClient httpClient) {
        this.config = config;
        this.httpClient = httpClient;
    }

    /**
     * Runs the ZAP spider against the target URL.
     * Returns the scan ID.
     */
    public String startSpider(String targetUrl) throws IOException, InterruptedException {
        String endpoint = config.getZapBaseUrl() +
                "/JSON/spider/action/scan/?apikey=" + config.getApiKey() +
                "&url=" + java.net.URLEncoder.encode(targetUrl, java.nio.charset.StandardCharsets.UTF_8);

        JsonNode response = zapGet(endpoint);
        String scanId = response.path("scan").asText();
        log.info("Spider started with scan ID: {}", scanId);
        return scanId;
    }

    /**
     * Polls the spider status until complete or timeout.
     */
    public void waitForSpider(String scanId) throws IOException, InterruptedException {
        log.info("Waiting for spider scan {} to complete...", scanId);
        long deadline = System.currentTimeMillis() + config.getTimeoutMs();

        while (System.currentTimeMillis() < deadline) {
            String endpoint = config.getZapBaseUrl() +
                    "/JSON/spider/view/status/?apikey=" + config.getApiKey() +
                    "&scanId=" + scanId;

            JsonNode response = zapGet(endpoint);
            int progress = response.path("status").asInt(0);
            log.info("Spider progress: {}%", progress);

            if (progress >= 100) {
                log.info("Spider scan complete.");
                return;
            }
            Thread.sleep(config.getPollIntervalMs());
        }
        log.warn("Spider scan timed out after {} ms", config.getTimeoutMs());
    }

    /**
     * Starts a ZAP active scan against the target URL.
     * Returns the scan ID.
     */
    public String startActiveScan(String targetUrl) throws IOException, InterruptedException {
        String endpoint = config.getZapBaseUrl() +
                "/JSON/ascan/action/scan/?apikey=" + config.getApiKey() +
                "&url=" + java.net.URLEncoder.encode(targetUrl, java.nio.charset.StandardCharsets.UTF_8);

        JsonNode response = zapGet(endpoint);
        String scanId = response.path("scan").asText();
        log.info("Active scan started with scan ID: {}", scanId);
        return scanId;
    }

    /**
     * Polls the active scan status until complete or timeout.
     */
    public void waitForActiveScan(String scanId) throws IOException, InterruptedException {
        log.info("Waiting for active scan {} to complete...", scanId);
        long deadline = System.currentTimeMillis() + config.getTimeoutMs();

        while (System.currentTimeMillis() < deadline) {
            String endpoint = config.getZapBaseUrl() +
                    "/JSON/ascan/view/status/?apikey=" + config.getApiKey() +
                    "&scanId=" + scanId;

            JsonNode response = zapGet(endpoint);
            int progress = response.path("status").asInt(0);
            log.info("Active scan progress: {}%", progress);

            if (progress >= 100) {
                log.info("Active scan complete.");
                return;
            }
            Thread.sleep(config.getPollIntervalMs());
        }
        log.warn("Active scan timed out after {} ms", config.getTimeoutMs());
    }

    /**
     * Retrieves all alerts from ZAP and maps them to SecurityFindings.
     */
    public List<SecurityFinding> getAlerts(String targetUrl) throws IOException, InterruptedException {
        String endpoint = config.getZapBaseUrl() +
                "/JSON/alert/view/alerts/?apikey=" + config.getApiKey() +
                "&baseurl=" + java.net.URLEncoder.encode(targetUrl, java.nio.charset.StandardCharsets.UTF_8);

        JsonNode response = zapGet(endpoint);
        JsonNode alerts = response.path("alerts");

        List<SecurityFinding> findings = new ArrayList<>();
        if (alerts.isArray()) {
            for (JsonNode alert : alerts) {
                findings.add(mapAlertToFinding(alert));
            }
        }

        log.info("Retrieved {} alerts from ZAP", findings.size());
        return findings;
    }

    /**
     * Runs a full scan: spider + active scan + retrieve alerts.
     */
    public List<SecurityFinding> runFullScan(String targetUrl) throws IOException, InterruptedException {
        // Step 1: Spider
        String spiderId = startSpider(targetUrl);
        waitForSpider(spiderId);

        // Step 2: Active scan
        String activeScanId = startActiveScan(targetUrl);
        waitForActiveScan(activeScanId);

        // Step 3: Get results
        return getAlerts(targetUrl);
    }

    private JsonNode zapGet(String url) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(request,
                HttpResponse.BodyHandlers.ofString());

        return mapper.readTree(response.body());
    }

    private SecurityFinding mapAlertToFinding(JsonNode alert) {
        String riskStr = alert.path("risk").asText("Informational");
        Severity severity = mapZapRisk(riskStr);
        OwaspCategory category = mapZapCweToOwasp(alert.path("cweid").asText("0"));

        return new SecurityFinding(
                category,
                severity,
                alert.path("alert").asText("Unknown Alert"),
                alert.path("description").asText(""),
                alert.path("evidence").asText(""),
                alert.path("solution").asText(""),
                alert.path("url").asText("")
        );
    }

    private Severity mapZapRisk(String risk) {
        return switch (risk.toLowerCase()) {
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low" -> Severity.LOW;
            case "informational" -> Severity.INFORMATIONAL;
            default -> Severity.MEDIUM;
        };
    }

    private OwaspCategory mapZapCweToOwasp(String cweId) {
        // Simplified CWE-to-OWASP mapping
        return switch (cweId) {
            case "89", "90", "91", "564" -> OwaspCategory.A03_INJECTION; // SQL injection variants
            case "79", "80" -> OwaspCategory.A03_INJECTION; // XSS
            case "78", "77" -> OwaspCategory.A03_INJECTION; // Command injection
            case "200", "209", "215" -> OwaspCategory.A05_SECURITY_MISCONFIGURATION;
            case "284", "285", "862", "863" -> OwaspCategory.A01_BROKEN_ACCESS_CONTROL;
            case "287", "384", "613" -> OwaspCategory.A07_AUTH_FAILURES;
            case "310", "311", "327", "328" -> OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES;
            case "918" -> OwaspCategory.A10_SSRF;
            default -> OwaspCategory.A05_SECURITY_MISCONFIGURATION;
        };
    }
}
