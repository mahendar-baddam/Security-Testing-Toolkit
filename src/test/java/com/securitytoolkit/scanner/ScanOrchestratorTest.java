package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.SecurityFinding;
import com.securitytoolkit.owasp.SecurityReport;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ScanOrchestratorTest {

    @Test
    void orchestratorRunsAllRegisteredScanners() {
        VulnerabilityScanner scanner1 = new VulnerabilityScanner() {
            @Override public String getName() { return "Scanner1"; }
            @Override public List<SecurityFinding> scan(String targetUrl) {
                return List.of(new SecurityFinding(
                        com.securitytoolkit.owasp.OwaspCategory.A03_INJECTION,
                        com.securitytoolkit.owasp.Severity.HIGH,
                        "Finding1", "desc", "ev", "fix", targetUrl));
            }
        };

        VulnerabilityScanner scanner2 = new VulnerabilityScanner() {
            @Override public String getName() { return "Scanner2"; }
            @Override public List<SecurityFinding> scan(String targetUrl) {
                return List.of(new SecurityFinding(
                        com.securitytoolkit.owasp.OwaspCategory.A05_SECURITY_MISCONFIGURATION,
                        com.securitytoolkit.owasp.Severity.MEDIUM,
                        "Finding2", "desc", "ev", "fix", targetUrl));
            }
        };

        ScanOrchestrator orchestrator = new ScanOrchestrator()
                .registerScanner(scanner1)
                .registerScanner(scanner2);

        SecurityReport report = orchestrator.runFullScan("https://example.com");

        assertEquals(2, report.getFindings().size());
        assertEquals("https://example.com", report.getTargetUrl());
        assertTrue(report.getDurationMs() >= 0);
    }

    @Test
    void orchestratorHandlesScannerFailure() {
        VulnerabilityScanner failingScanner = new VulnerabilityScanner() {
            @Override public String getName() { return "Failing"; }
            @Override public List<SecurityFinding> scan(String targetUrl) {
                throw new RuntimeException("Scanner crashed!");
            }
        };

        VulnerabilityScanner workingScanner = new VulnerabilityScanner() {
            @Override public String getName() { return "Working"; }
            @Override public List<SecurityFinding> scan(String targetUrl) {
                return List.of(new SecurityFinding(
                        com.securitytoolkit.owasp.OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
                        com.securitytoolkit.owasp.Severity.LOW,
                        "OK", "desc", "ev", "fix", targetUrl));
            }
        };

        ScanOrchestrator orchestrator = new ScanOrchestrator()
                .registerScanner(failingScanner)
                .registerScanner(workingScanner);

        SecurityReport report = orchestrator.runFullScan("https://example.com");

        // Working scanner's finding should still be present
        assertEquals(1, report.getFindings().size());
    }

    @Test
    void createDefaultRegistersAllScanners() {
        ScanOrchestrator orchestrator = ScanOrchestrator.createDefault();
        // Run against a non-existent target — should not crash
        SecurityReport report = orchestrator.runFullScan("http://localhost:99999");
        assertNotNull(report);
    }
}
