# Security Testing Toolkit

An end-to-end security testing framework covering the **OWASP Top 10 (2021)**, with built-in vulnerability scanners and integrations with **OWASP ZAP** and **Burp Suite**.

## Benefits

**1. One command, full scan**
Instead of using 5 different tools manually, you run one command and get a unified report covering headers, SSL, injection, and access control all at once.

**2. Catches real OWASP Top 10 issues automatically**
The OWASP Top 10 are the most common ways apps get hacked. This toolkit checks for them without you needing to know what each one means — it finds them and tells you exactly how to fix them.

**3. Plain English results**
No raw network dumps or cryptic logs. Every finding tells you what the problem is, what the evidence is, and how to fix it.

**4. Pluggable — grows with you**
Need a new check? Just implement one interface (`VulnerabilityScanner`) and plug it in. No need to touch any existing code.

**5. Integrates with industry tools**
- **OWASP ZAP** — adds deep automated scanning with one extra flag (`--zap`)
- **Burp Suite** — step-by-step guide for manual testing alongside automated scans

**6. CI/CD friendly**
Exits with code `2` if critical/high findings are found — plug it into your build pipeline and fail the build before insecure code ships.

```yaml
# GitHub Actions example
- run: java -jar toolkit.jar https://qa.myapp.com
```

**7. Free and open**
No license fees, no SaaS subscriptions. Runs entirely on your machine with your own code.

> **Bottom line:** It's like having a security engineer run a quick audit on any URL in under 5 seconds, every time you deploy.

## Features

### Built-in Vulnerability Scanners
| Scanner | OWASP Coverage | What It Does |
|---------|---------------|--------------|
| **SecurityHeaderScanner** | A01, A02, A05, A07 | Checks for missing/insecure security headers and cookie flags |
| **SslTlsScanner** | A02 | Validates HTTPS, TLS version, cipher suites, and certificate expiry |
| **InjectionScanner** | A03 | Detects SQL injection and reflected XSS via form and URL parameter fuzzing |
| **AccessControlScanner** | A01 | Probes sensitive paths (admin panels, config files, backups) |

### Tool Integrations
| Tool | Integration Type | Details |
|------|-----------------|---------|
| **OWASP ZAP** | Programmatic (REST API) | Spider + Active Scan + Alert retrieval via `ZapClient` |
| **Burp Suite** | Documented workflow | Step-by-step manual/semi-automated testing guide |

### OWASP Top 10 (2021) Coverage
- **A01** Broken Access Control — path probing, cookie SameSite checks
- **A02** Cryptographic Failures — SSL/TLS validation, cookie Secure flag
- **A03** Injection — SQL injection, XSS detection
- **A04** Insecure Design — *(covered via manual Burp Suite testing)*
- **A05** Security Misconfiguration — header analysis, info disclosure
- **A06** Vulnerable Components — *(covered via dependency scanning tools)*
- **A07** Authentication Failures — cookie HttpOnly, session checks
- **A08** Software/Data Integrity — *(covered via manual Burp Suite testing)*
- **A09** Logging & Monitoring — *(covered via manual review)*
- **A10** SSRF — *(covered via ZAP active scan)*

## Quick Start

### Prerequisites
- Java 17+
- Maven 3.8+
- (Optional) OWASP ZAP running for automated scanning
- (Optional) Burp Suite for manual testing

### Build
```bash
mvn clean package
```

### Run Tests
```bash
mvn test
```

### Run a Scan
```bash
# Built-in scanners only
java -jar target/security-testing-toolkit-1.0.0-SNAPSHOT.jar https://target-site.com

# With OWASP ZAP integration
java -jar target/security-testing-toolkit-1.0.0-SNAPSHOT.jar https://target-site.com \
  --zap http://localhost:8080 \
  --zap-key YOUR_API_KEY
```

### Exit Codes
| Code | Meaning |
|------|---------|
| `0` | No critical/high findings |
| `1` | Usage error |
| `2` | Critical or high severity findings detected |

## Project Structure
```
src/
├── main/java/com/securitytoolkit/
│   ├── SecurityToolkitRunner.java          # CLI entry point
│   ├── owasp/
│   │   ├── OwaspCategory.java              # OWASP Top 10 enum
│   │   ├── Severity.java                   # Finding severity levels
│   │   ├── SecurityFinding.java            # Individual finding model
│   │   └── SecurityReport.java             # Aggregated report
│   ├── scanner/
│   │   ├── VulnerabilityScanner.java       # Scanner interface
│   │   ├── SecurityHeaderScanner.java      # HTTP header checks
│   │   ├── SslTlsScanner.java             # SSL/TLS validation
│   │   ├── InjectionScanner.java           # SQL/XSS injection detection
│   │   ├── AccessControlScanner.java       # Sensitive path probing
│   │   └── ScanOrchestrator.java           # Multi-scanner orchestration
│   └── zap/
│       ├── ZapConfig.java                  # ZAP connection config
│       ├── ZapClient.java                  # ZAP REST API client
│       └── ZapScannerAdapter.java          # ZAP as VulnerabilityScanner
├── main/resources/
│   └── logback.xml                         # Logging configuration
└── test/java/com/securitytoolkit/          # Unit tests for all components
docs/
└── BURP_SUITE_GUIDE.md                     # Burp Suite usage documentation
```

## Usage as a Library

```java
import com.securitytoolkit.scanner.ScanOrchestrator;
import com.securitytoolkit.owasp.SecurityReport;

// Use all built-in scanners
ScanOrchestrator orchestrator = ScanOrchestrator.createDefault();
SecurityReport report = orchestrator.runFullScan("https://example.com");
System.out.println(report.getSummary());

// Or pick specific scanners
ScanOrchestrator custom = new ScanOrchestrator()
    .registerScanner(new SecurityHeaderScanner())
    .registerScanner(new SslTlsScanner());
SecurityReport headerReport = custom.runFullScan("https://example.com");
```

## Adding Custom Scanners

Implement `VulnerabilityScanner` and register it:

```java
public class MyCustomScanner implements VulnerabilityScanner {
    @Override public String getName() { return "My Scanner"; }
    @Override public List<SecurityFinding> scan(String targetUrl) {
        // Your scanning logic
        return findings;
    }
}

orchestrator.registerScanner(new MyCustomScanner());
```

## Important

**Always obtain proper authorization before scanning any target.** Unauthorized security testing is illegal and unethical. This toolkit is intended for:
- Testing your own applications
- Authorized penetration testing engagements
- Security research in controlled environments

## License

MIT
