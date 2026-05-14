package com.securitytoolkit.owasp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityFindingTest {

    @Test
    void findingHasAllFields() {
        SecurityFinding finding = new SecurityFinding(
                OwaspCategory.A03_INJECTION,
                Severity.CRITICAL,
                "SQL Injection Found",
                "User input concatenated into SQL query",
                "' OR '1'='1",
                "Use parameterized queries",
                "https://example.com/login"
        );

        assertEquals(OwaspCategory.A03_INJECTION, finding.getCategory());
        assertEquals(Severity.CRITICAL, finding.getSeverity());
        assertEquals("SQL Injection Found", finding.getTitle());
        assertEquals("User input concatenated into SQL query", finding.getDescription());
        assertEquals("' OR '1'='1", finding.getEvidence());
        assertEquals("Use parameterized queries", finding.getRemediation());
        assertEquals("https://example.com/login", finding.getTargetUrl());
        assertNotNull(finding.getTimestamp());
    }

    @Test
    void toStringContainsKeyInfo() {
        SecurityFinding finding = new SecurityFinding(
                OwaspCategory.A01_BROKEN_ACCESS_CONTROL,
                Severity.HIGH,
                "IDOR Detected",
                "Direct object reference allows unauthorized access",
                "/api/user/123",
                "Implement proper authorization checks",
                "https://example.com/api/user/123"
        );

        String str = finding.toString();
        assertTrue(str.contains("HIGH"));
        assertTrue(str.contains("A01:2021"));
        assertTrue(str.contains("IDOR Detected"));
    }
}
