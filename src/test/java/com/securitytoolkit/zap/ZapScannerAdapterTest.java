package com.securitytoolkit.zap;

import com.securitytoolkit.owasp.SecurityFinding;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class ZapScannerAdapterTest {

    @Test
    void delegatesToZapClient() throws Exception {
        ZapClient mockClient = mock(ZapClient.class);
        SecurityFinding finding = new SecurityFinding(
                com.securitytoolkit.owasp.OwaspCategory.A03_INJECTION,
                com.securitytoolkit.owasp.Severity.HIGH,
                "Test", "desc", "ev", "fix", "https://example.com");
        when(mockClient.runFullScan("https://example.com"))
                .thenReturn(List.of(finding));

        ZapScannerAdapter adapter = new ZapScannerAdapter(mockClient);
        List<SecurityFinding> findings = adapter.scan("https://example.com");

        assertEquals(1, findings.size());
        assertEquals("Test", findings.get(0).getTitle());
    }

    @Test
    void returnsEmptyOnFailure() throws Exception {
        ZapClient mockClient = mock(ZapClient.class);
        when(mockClient.runFullScan(anyString()))
                .thenThrow(new RuntimeException("ZAP not running"));

        ZapScannerAdapter adapter = new ZapScannerAdapter(mockClient);
        List<SecurityFinding> findings = adapter.scan("https://example.com");

        assertTrue(findings.isEmpty());
    }

    @Test
    void nameIsCorrect() {
        ZapClient mockClient = mock(ZapClient.class);
        ZapScannerAdapter adapter = new ZapScannerAdapter(mockClient);
        assertEquals("OWASP ZAP Scanner", adapter.getName());
    }
}
