package com.securitytoolkit;

import com.securitytoolkit.owasp.SecurityReport;
import com.securitytoolkit.scanner.ScanOrchestrator;
import com.securitytoolkit.zap.ZapClient;
import com.securitytoolkit.zap.ZapConfig;
import com.securitytoolkit.zap.ZapScannerAdapter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Main entry point for the Security Testing Toolkit.
 *
 * Usage:
 *   java -jar security-testing-toolkit.jar <targetUrl> [--zap <zapUrl> --zap-key <apiKey>]
 */
public class SecurityToolkitRunner {

    private static final Logger log = LoggerFactory.getLogger(SecurityToolkitRunner.class);

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: java -jar security-testing-toolkit.jar <targetUrl> [--zap <zapUrl> --zap-key <apiKey>]");
            System.exit(1);
        }

        String targetUrl = args[0];
        String zapUrl = null;
        String zapApiKey = "";

        // Parse optional ZAP arguments
        for (int i = 1; i < args.length; i++) {
            if ("--zap".equals(args[i]) && i + 1 < args.length) {
                zapUrl = args[++i];
            } else if ("--zap-key".equals(args[i]) && i + 1 < args.length) {
                zapApiKey = args[++i];
            }
        }

        log.info("Security Testing Toolkit starting...");
        log.info("Target: {}", targetUrl);

        // Build orchestrator with built-in scanners
        ScanOrchestrator orchestrator = ScanOrchestrator.createDefault();

        // Add ZAP scanner if configured
        if (zapUrl != null) {
            log.info("OWASP ZAP integration enabled at: {}", zapUrl);
            ZapConfig zapConfig = ZapConfig.builder()
                    .zapBaseUrl(zapUrl)
                    .apiKey(zapApiKey)
                    .build();
            ZapClient zapClient = new ZapClient(zapConfig);
            orchestrator.registerScanner(new ZapScannerAdapter(zapClient));
        }

        // Run full scan
        SecurityReport report = orchestrator.runFullScan(targetUrl);

        // Output report
        System.out.println(report.getSummary());

        // Exit with non-zero if critical/high findings exist
        long criticalOrHigh = report.countBySeverity(com.securitytoolkit.owasp.Severity.CRITICAL)
                + report.countBySeverity(com.securitytoolkit.owasp.Severity.HIGH);
        if (criticalOrHigh > 0) {
            log.warn("Found {} critical/high severity findings!", criticalOrHigh);
            System.exit(2);
        }
    }
}
