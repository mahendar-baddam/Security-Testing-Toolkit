package com.securitytoolkit.scanner;

import com.securitytoolkit.owasp.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.*;
import java.io.IOException;
import java.net.URI;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

/**
 * Validates SSL/TLS certificate configuration.
 * Maps to A02 (Cryptographic Failures) in OWASP Top 10.
 */
public class SslTlsScanner implements VulnerabilityScanner {

    private static final Logger log = LoggerFactory.getLogger(SslTlsScanner.class);
    private static final int EXPIRY_WARNING_DAYS = 30;

    @Override
    public String getName() {
        return "SSL/TLS Scanner";
    }

    @Override
    public List<SecurityFinding> scan(String targetUrl) {
        List<SecurityFinding> findings = new ArrayList<>();
        log.info("Starting SSL/TLS scan for: {}", targetUrl);

        URI uri = URI.create(targetUrl);

        // Check if HTTPS is used
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            findings.add(new SecurityFinding(
                    OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                    Severity.HIGH,
                    "No HTTPS",
                    "The target URL does not use HTTPS. All traffic is transmitted in cleartext.",
                    "Scheme: " + uri.getScheme(),
                    "Enable HTTPS with a valid TLS certificate.",
                    targetUrl
            ));
            return findings;
        }

        try {
            String host = uri.getHost();
            int port = uri.getPort() > 0 ? uri.getPort() : 443;

            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, null, null);
            SSLSocketFactory factory = ctx.getSocketFactory();

            try (SSLSocket socket = (SSLSocket) factory.createSocket(host, port)) {
                socket.setSoTimeout(10_000);
                socket.startHandshake();

                SSLSession session = socket.getSession();

                // Check protocol version
                String protocol = session.getProtocol();
                if ("TLSv1".equals(protocol) || "TLSv1.1".equals(protocol) || "SSLv3".equals(protocol)) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                            Severity.HIGH,
                            "Outdated TLS Protocol",
                            "The server uses " + protocol + ", which is deprecated and insecure.",
                            "Protocol: " + protocol,
                            "Upgrade to TLSv1.2 or TLSv1.3.",
                            targetUrl
                    ));
                }

                // Check cipher suite
                String cipher = session.getCipherSuite();
                if (cipher.contains("NULL") || cipher.contains("EXPORT") ||
                    cipher.contains("RC4") || cipher.contains("DES") ||
                    cipher.contains("MD5")) {
                    findings.add(new SecurityFinding(
                            OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                            Severity.HIGH,
                            "Weak Cipher Suite",
                            "The server uses a weak cipher suite: " + cipher,
                            "Cipher: " + cipher,
                            "Configure the server to use only strong cipher suites.",
                            targetUrl
                    ));
                }

                // Check certificate expiry
                Certificate[] certs = session.getPeerCertificates();
                if (certs.length > 0 && certs[0] instanceof X509Certificate) {
                    X509Certificate x509 = (X509Certificate) certs[0];
                    Date notAfter = x509.getNotAfter();
                    Date notBefore = x509.getNotBefore();
                    Date now = new Date();

                    if (now.after(notAfter)) {
                        findings.add(new SecurityFinding(
                                OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                                Severity.CRITICAL,
                                "Expired SSL Certificate",
                                "The SSL certificate expired on " + notAfter,
                                "NotAfter: " + notAfter,
                                "Renew the SSL certificate immediately.",
                                targetUrl
                        ));
                    } else if (now.before(notBefore)) {
                        findings.add(new SecurityFinding(
                                OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                                Severity.HIGH,
                                "Certificate Not Yet Valid",
                                "The SSL certificate is not valid until " + notBefore,
                                "NotBefore: " + notBefore,
                                "Check the server clock or get a certificate with correct validity dates.",
                                targetUrl
                        ));
                    } else {
                        long daysUntilExpiry = ChronoUnit.DAYS.between(Instant.now(), notAfter.toInstant());
                        if (daysUntilExpiry <= EXPIRY_WARNING_DAYS) {
                            findings.add(new SecurityFinding(
                                    OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                                    Severity.MEDIUM,
                                    "Certificate Expiring Soon",
                                    "The SSL certificate expires in " + daysUntilExpiry + " days on " + notAfter,
                                    "Days until expiry: " + daysUntilExpiry,
                                    "Plan to renew the SSL certificate before it expires.",
                                    targetUrl
                            ));
                        }
                    }

                    // Check key size
                    int keySize = getKeySize(x509);
                    if (keySize > 0 && keySize < 2048) {
                        findings.add(new SecurityFinding(
                                OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                                Severity.HIGH,
                                "Weak Certificate Key Size",
                                "The certificate uses a " + keySize + "-bit key, which is below the recommended minimum of 2048 bits.",
                                "Key size: " + keySize,
                                "Use a certificate with at least a 2048-bit RSA key or 256-bit ECDSA key.",
                                targetUrl
                        ));
                    }
                }
            }

            log.info("SSL/TLS scan complete. {} findings.", findings.size());

        } catch (SSLHandshakeException e) {
            findings.add(new SecurityFinding(
                    OwaspCategory.A02_CRYPTOGRAPHIC_FAILURES,
                    Severity.HIGH,
                    "SSL Handshake Failure",
                    "Could not complete SSL handshake: " + e.getMessage(),
                    e.getMessage(),
                    "Verify the server's SSL certificate and configuration.",
                    targetUrl
            ));
        } catch (IOException e) {
            log.error("Connection error scanning {}: {}", targetUrl, e.getMessage());
        } catch (Exception e) {
            log.error("Error during SSL scan of {}: {}", targetUrl, e.getMessage());
        }

        return findings;
    }

    private int getKeySize(X509Certificate cert) {
        try {
            var key = cert.getPublicKey();
            if (key instanceof java.security.interfaces.RSAPublicKey) {
                return ((java.security.interfaces.RSAPublicKey) key).getModulus().bitLength();
            } else if (key instanceof java.security.interfaces.ECPublicKey) {
                return ((java.security.interfaces.ECPublicKey) key).getParams().getOrder().bitLength();
            }
        } catch (Exception e) {
            log.warn("Could not determine key size: {}", e.getMessage());
        }
        return -1;
    }
}
