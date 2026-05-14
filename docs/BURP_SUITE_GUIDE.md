# Burp Suite Integration Guide

This document describes how to use Burp Suite alongside the Security Testing Toolkit for comprehensive web application security testing.

## Overview

Burp Suite is a commercial web security testing platform. While OWASP ZAP is integrated programmatically via its REST API, Burp Suite is used as a complementary manual/semi-automated tool. This guide covers setup, configuration, and recommended workflows.

---

## 1. Setup

### Prerequisites
- **Burp Suite Community** (free) or **Burp Suite Professional** (paid)
- Download from: https://portswigger.net/burp/releases
- Java 17+ (already required by this toolkit)

### Proxy Configuration
1. Launch Burp Suite
2. Go to **Proxy > Options**
3. Default listener: `127.0.0.1:8080`  
   *(Change to `8081` if running OWASP ZAP on `8080`)*
4. Configure your browser to use the Burp proxy:
   - HTTP Proxy: `127.0.0.1`
   - Port: `8080` (or `8081`)

### CA Certificate Installation
1. Navigate to `http://burpsuite` in your proxied browser
2. Download the CA certificate
3. Install it in your browser's certificate store
4. This enables HTTPS interception

---

## 2. Recommended Testing Workflow

### Phase 1: Passive Reconnaissance
1. Browse the target application manually through Burp proxy
2. Review **Proxy > HTTP History** for all requests/responses
3. Check **Target > Site Map** for application structure
4. Review **Dashboard > Issues** for passively detected vulnerabilities

### Phase 2: Active Scanning (Professional Only)
1. Right-click on a target in the site map
2. Select **Scan** or **Actively scan this host**
3. Configure scan settings:
   - **Scan type**: Crawl and audit
   - **Crawl limits**: Set max depth and page count
   - **Audit optimization**: Set speed vs. thoroughness

### Phase 3: Manual Testing with Repeater
Use Burp Repeater for targeted testing of specific OWASP categories:

#### A01 - Broken Access Control
```
1. Capture an authenticated request
2. Send to Repeater
3. Modify/remove session tokens
4. Test accessing other users' resources (IDOR)
5. Try escalating privileges by modifying role parameters
```

#### A02 - Cryptographic Failures
```
1. Check for sensitive data in HTTP (non-HTTPS) responses
2. Inspect cookies for Secure/HttpOnly flags
3. Look for API keys or credentials in responses
4. Check for weak TLS configurations in Proxy history
```

#### A03 - Injection
```
1. Identify input parameters in Proxy history
2. Send to Intruder with injection payload lists
3. Use sqlmap integration for SQL injection
4. Test XSS with Burp's built-in XSS payloads
5. Check for template injection, LDAP injection, etc.
```

#### A05 - Security Misconfiguration
```
1. Review response headers in Proxy history
2. Check for verbose error messages
3. Look for default credentials on admin panels
4. Identify unnecessary HTTP methods (OPTIONS request)
```

#### A07 - Authentication Failures
```
1. Test login with common credential pairs
2. Check for account lockout mechanisms
3. Inspect session token randomness (Sequencer)
4. Test password reset functionality
5. Check for session fixation
```

#### A10 - SSRF
```
1. Identify URL parameters that fetch remote resources
2. Test with internal IP addresses (127.0.0.1, 10.x.x.x, 192.168.x.x)
3. Test with cloud metadata endpoints (169.254.169.254)
4. Use Burp Collaborator for out-of-band detection
```

---

## 3. Intruder Attack Types

| Attack Type      | Use Case                                        |
|------------------|------------------------------------------------|
| **Sniper**       | Single parameter fuzzing                        |
| **Battering Ram** | Same payload in all positions                  |
| **Pitchfork**    | Multiple parameters with matched payloads       |
| **Cluster Bomb** | All combinations of multiple payload sets       |

### Recommended Payload Lists
- **SQL Injection**: `SecLists/Fuzzing/SQLi/`
- **XSS**: `SecLists/Fuzzing/XSS/`
- **Directory Traversal**: `SecLists/Fuzzing/LFI/`
- **Common Passwords**: `SecLists/Passwords/Common-Credentials/`

---

## 4. Burp Extensions for Enhanced Testing

| Extension              | Purpose                                   |
|-----------------------|-------------------------------------------|
| **Logger++**          | Enhanced request/response logging         |
| **Autorize**          | Automated authorization testing           |
| **JWT Editor**        | JWT token manipulation                    |
| **Param Miner**       | Hidden parameter discovery                |
| **Active Scan++**     | Additional active scan checks             |
| **Hackvertor**        | Payload encoding/decoding                 |
| **Turbo Intruder**    | High-speed brute-force scanning           |

Install via **Extender > BApp Store**.

---

## 5. Exporting Results

### To integrate Burp findings with this toolkit:

1. **Export as XML**:  
   - Target > Site Map > Right-click > **Report selected issues**
   - Format: XML
   
2. **Export as HTML** for stakeholder reports:
   - Include evidence, remediation, and severity ratings

3. **Programmatic export** (Professional):
   - Use Burp's REST API or Burp Extensions API
   - Parse XML into `SecurityFinding` objects for unified reporting

### Example: Parsing Burp XML Export
```java
// Future integration point — parse Burp Suite XML reports
// into SecurityFinding objects for unified reporting
// See: com.securitytoolkit.owasp.SecurityFinding
```

---

## 6. Combining with Toolkit Scanners

Recommended workflow for comprehensive testing:

```
┌─────────────────────────────────────────┐
│  1. Run Toolkit Automated Scanners      │
│     - SecurityHeaderScanner             │
│     - SslTlsScanner                     │
│     - InjectionScanner                  │
│     - AccessControlScanner              │
├─────────────────────────────────────────┤
│  2. Run OWASP ZAP via ZapClient         │
│     - Spider + Active Scan              │
│     - Automated alert collection        │
├─────────────────────────────────────────┤
│  3. Manual Testing with Burp Suite      │
│     - Targeted testing per OWASP cat.   │
│     - Business logic testing            │
│     - Authentication/Authorization      │
├─────────────────────────────────────────┤
│  4. Unified Report                      │
│     - Merge all findings                │
│     - Deduplicate                       │
│     - Prioritize by severity            │
└─────────────────────────────────────────┘
```

---

## 7. Tips & Best Practices

- **Always get authorization** before scanning any target
- Use **scope** settings in both ZAP and Burp to stay within authorized targets
- Run automated scans during off-peak hours to minimize impact
- Save Burp project files (`.burp`) for audit trails
- Use **Collaborator** (Professional) for out-of-band vulnerability detection
- Compare automated findings between ZAP and Burp for coverage gaps
