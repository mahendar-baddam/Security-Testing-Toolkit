package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * Orchestrates multiple vulnerability scanners and produces a unified SecurityReport.
 */
public class ScanOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(ScanOrchestrator.class);

    private final List<VulnerabilityScanner> scanners;

    public ScanOrchestrator() {
        this.scanners = new ArrayList<>();
    }

    public ScanOrchestrator registerScanner(VulnerabilityScanner scanner) {
        scanners.add(scanner);
        return this;
    }

    public SecurityReport runFullScan(String targetUrl) {
        log.info("Starting full security scan for: {}", targetUrl);
        long start = System.currentTimeMillis();

        List<SecurityFinding> allFindings = new ArrayList<>();

        for (VulnerabilityScanner scanner : scanners) {
            log.info("Running scanner: {}", scanner.getName());
            try {
                List<SecurityFinding> findings = scanner.scan(targetUrl);
                allFindings.addAll(findings);
                log.info("  {} produced {} findings", scanner.getName(), findings.size());
            } catch (Exception e) {
                log.error("Scanner {} failed: {}", scanner.getName(), e.getMessage());
            }
        }

        long duration = System.currentTimeMillis() - start;
        SecurityReport report = new SecurityReport(targetUrl, allFindings, duration);
        log.info("Full scan complete in {} ms. Total findings: {}", duration, allFindings.size());

        return report;
    }

    /**
     * Creates a fully-loaded orchestrator with all built-in scanners.
     */
    public static ScanOrchestrator createDefault() {
        return new ScanOrchestrator()
                .registerScanner(new SecurityHeaderScanner())
                .registerScanner(new SslTlsScanner())
                .registerScanner(new InjectionScanner())
                .registerScanner(new AccessControlScanner());
    }
}
