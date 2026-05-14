package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.OwaspCategory;
import com.securitytoolkit.owasp.SecurityFinding;
import com.securitytoolkit.owasp.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SslTlsScannerTest {

    @Test
    void detectsHttpTarget() {
        SslTlsScanner scanner = new SslTlsScanner();
        List<SecurityFinding> findings = scanner.scan("http://example.com");

        assertEquals(1, findings.size());
        SecurityFinding finding = findings.get(0);
        assertEquals(OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES, finding.getCategory());
        assertEquals(Severity.HIGH, finding.getSeverity());
        assertTrue(finding.getTitle().contains("No HTTPS"));
    }

    @Test
    void scannerNameIsCorrect() {
        SslTlsScanner scanner = new SslTlsScanner();
        assertEquals("SSL/TLS Scanner", scanner.getName());
    }
}
