package com.securitytoolkit.owasp;

/**
 * Enumerates the OWASP Top 10 (2021) vulnerability categories.
 */
public enum OwaspCategory {

    A01_BROKEN_ACCESS_CONTROL("A01:2021", "Broken Access Control",
            "Failures allowing users to act outside their intended permissions."),

    A02_CRYPTOGRAPHIC_FAILURES("A02:2021", "Cryptographic Failures",
            "Failures related to cryptography that expose sensitive data."),

    A03_INJECTION("A03:2021", "Injection",
            "User-supplied data is not validated, filtered, or sanitized by the application."),

    A04_INSECURE_DESIGN("A04:2021", "Insecure Design",
            "Missing or ineffective control design leading to weaknesses."),

    A05_SECURITY_MISCONFIGURATION("A05:2021", "Security Misconfiguration",
            "Missing appropriate security hardening or improperly configured permissions."),

    A06_VULNERABLE_COMPONENTS("A06:2021", "Vulnerable and Outdated Components",
            "Using components with known vulnerabilities."),

    A07_AUTH_FAILURES("A07:2021", "Identification and Authentication Failures",
            "Confirmation of user identity, authentication, and session management weaknesses."),

    A08_SOFTWARE_DATA_INTEGRITY("A08:2021", "Software and Data Integrity Failures",
            "Code and infrastructure that does not protect against integrity violations."),

    A09_LOGGING_MONITORING_FAILURES("A09:2021", "Security Logging and Monitoring Failures",
            "Insufficient logging, detection, monitoring, and active response."),

    A10_SSRF("A10:2021", "Server-Side Request Forgery (SSRF)",
            "Web application fetches a remote resource without validating the user-supplied URL.");

    private final String code;
    private final String name;
    private final String description;

    OwaspCategory(String code, String name, String description) {
        this.code = code;
        this.name = name;
        this.description = description;
    }

    public String getCode() { return code; }
    public String getName() { return name; }
    public String getDescription() { return description; }
}
