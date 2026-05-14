package com.securitytoolkit.owasp;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SecurityReportTest {

    @Test
    void reportSummaryContainsCounts() {
        List<SecurityFinding> findings = List.of(
                new SecurityFinding(OwaspCategory.A03_INJECTION, Severity.CRITICAL,
                        "SQLi", "desc", "ev", "fix", "https://example.com"),
                new SecurityFinding(OwaspCategory.A03_INJECTION, Severity.HIGH,
                        "XSS", "desc", "ev", "fix", "https://example.com"),
                new SecurityFinding(OwaspCategory.A05_SECURITY_MISCONFIGURATION, Severity.MEDIUM,
                        "Missing Header", "desc", "ev", "fix", "https://example.com"),
                new SecurityFinding(OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES, Severity.LOW,
                        "Weak Cipher", "desc", "ev", "fix", "https://example.com")
        );

        SecurityReport report = new SecurityReport("https://example.com", findings, 1500);

        assertEquals("https://example.com", report.getTargetUrl());
        assertEquals(4, report.getFindings().size());
        assertEquals(1500, report.getDurationMs());
        assertEquals(1, report.countBySeverity(Severity.CRITICAL));
        assertEquals(1, report.countBySeverity(Severity.HIGH));
        assertEquals(1, report.countBySeverity(Severity.MEDIUM));
        assertEquals(1, report.countBySeverity(Severity.LOW));
        assertEquals(0, report.countBySeverity(Severity.INFORMATIONAL));
        assertEquals(2, report.countByCategory(OwaspCategory.A03_INJECTION));
    }

    @Test
    void reportSummaryFormatsCorrectly() {
        List<SecurityFinding> findings = List.of(
                new SecurityFinding(OwaspCategory.A01_BROKEN_ACCESS_CONTROL, Severity.HIGH,
                        "Open Admin", "desc", "ev", "fix", "https://example.com/admin")
        );

        SecurityReport report = new SecurityReport("https://example.com", findings, 500);
        String summary = report.getSummary();

        assertTrue(summary.contains("Security Report"));
        assertTrue(summary.contains("https://example.com"));
        assertTrue(summary.contains("Total findings: 1"));
        assertTrue(summary.contains("HIGH"));
    }

    @Test
    void findingsListIsImmutable() {
        List<SecurityFinding> findings = new java.util.ArrayList<>();
        findings.add(new SecurityFinding(OwaspCategory.A03_INJECTION, Severity.LOW,
                "Test", "desc", "ev", "fix", "https://example.com"));

        SecurityReport report = new SecurityReport("https://example.com", findings, 100);

        assertThrows(UnsupportedOperationException.class, () ->
                report.getFindings().add(new SecurityFinding(
                        OwaspCategory.A03_INJECTION, Severity.LOW,
                        "Hack", "desc", "ev", "fix", "https://example.com"
                ))
        );
    }
}
