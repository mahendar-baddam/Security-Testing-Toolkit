package com.securitytoolkit.zap;

import com.securitytoolkit.owasp.SecurityFinding;
import com.securitytoolkit.scanner.VulnerabilityScanner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.List;

/**
 * Adapter that wraps ZapClient as a VulnerabilityScanner so it can be
 * plugged into the ScanOrchestrator pipeline.
 */
public class ZapScannerAdapter implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(ZapScannerAdapter.class);

    private final ZapClient zapClient;

    public ZapScannerAdapter(ZapClient zapClient) {
        this.zapClient = zapClient;
    }

    @Override
    public String getName() {
        return "OWASP ZAP Scanner";
    }

    @Override
    public List<SecurityFinding> scan(String targetUrl) {
        try {
            return zapClient.runFullScan(targetUrl);
        } catch (Exception e) {
            log.error("ZAP scan failed: {}. Is ZAP running?", e.getMessage());
            return Collections.emptyList();
        }
    }
}
