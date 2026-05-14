package com.securitytoolkit.owasp;

import java.time.Instant;

/**
 * Represents a single security finding from a test or scan.
 */
public class SecurityFinding {

    private final OwaspCategory category;
    private final Severity severity;
    private final String title;
    private final String description;
    private final String evidence;
    private final String remediation;
    private final String targetUrl;
    private final Instant timestamp;

    public SecurityFinding(OwaspCategory category, Severity severity, String title,
                           String description, String evidence, String remediation,
                           String targetUrl) {
        this.category = category;
        this.severity = severity;
        this.title = title;
        this.description = description;
        this.evidence = evidence;
        this.remediation = remediation;
        this.targetUrl = targetUrl;
        this.timestamp = Instant.now();
    }

    public OwaspCategory getCategory() { return category; }
    public Severity getSeverity() { return severity; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public String getEvidence() { return evidence; }
    public String getRemediation() { return remediation; }
    public String getTargetUrl() { return targetUrl; }
    public Instant getTimestamp() { return timestamp; }

    @Override
    public String toString() {
        return String.format("[%s] %s - %s: %s (target: %s)",
                severity, category.getCode(), title, description, targetUrl);
    }
}
