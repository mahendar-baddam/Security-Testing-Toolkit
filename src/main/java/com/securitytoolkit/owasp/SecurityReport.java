package com.securitytoolkit.owasp;

import java.util.List;

/**
 * Aggregated report of all security findings from a test run.
 */
public class SecurityReport {

    private final String targetUrl;
    private final List<SecurityFinding> findings;
    private final long durationMs;

    public SecurityReport(String targetUrl, List<SecurityFinding> findings, long durationMs) {
        this.targetUrl = targetUrl;
        this.findings = List.copyOf(findings);
        this.durationMs = durationMs;
    }

    public String getTargetUrl() { return targetUrl; }
    public List<SecurityFinding> getFindings() { return findings; }
    public long getDurationMs() { return durationMs; }

    public long countBySeverity(Severity severity) {
        return findings.stream().filter(f -> f.getSeverity() == severity).count();
    }

    public long countByCategory(OwaspCategory category) {
        return findings.stream().filter(f -> f.getCategory() == category).count();
    }

    public String getSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Security Report ===\n");
        sb.append(String.format("Target: %s%n", targetUrl));
        sb.append(String.format("Duration: %d ms%n", durationMs));
        sb.append(String.format("Total findings: %d%n", findings.size()));
        sb.append(String.format("  CRITICAL: %d%n", countBySeverity(Severity.CRITICAL)));
        sb.append(String.format("  HIGH:     %d%n", countBySeverity(Severity.HIGH)));
        sb.append(String.format("  MEDIUM:   %d%n", countBySeverity(Severity.MEDIUM)));
        sb.append(String.format("  LOW:      %d%n", countBySeverity(Severity.LOW)));
        sb.append(String.format("  INFO:     %d%n", countBySeverity(Severity.INFORMATIONAL)));
        sb.append("\n--- Findings ---\n");
        for (SecurityFinding f : findings) {
            sb.append(f.toString()).append("\n");
        }
        return sb.toString();
    }
}
