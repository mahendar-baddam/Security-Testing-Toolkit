package com.securitytoolkit.zap;

/**
 * Configuration for connecting to an OWASP ZAP instance.
 */
public class ZapConfig {

    private final String zapBaseUrl;
    private final String apiKey;
    private final int pollIntervalMs;
    private final int timeoutMs;

    private ZapConfig(Builder builder) {
        this.zapBaseUrl = builder.zapBaseUrl;
        this.apiKey = builder.apiKey;
        this.pollIntervalMs = builder.pollIntervalMs;
        this.timeoutMs = builder.timeoutMs;
    }

    public String getZapBaseUrl() { return zapBaseUrl; }
    public String getApiKey() { return apiKey; }
    public int getPollIntervalMs() { return pollIntervalMs; }
    public int getTimeoutMs() { return timeoutMs; }

    public static Builder builder() { return new Builder(); }

    public static class Builder {
        private String zapBaseUrl = "http://localhost:8080";
        private String apiKey = "";
        private int pollIntervalMs = 2000;
        private int timeoutMs = 300_000; // 5 minutes

        public Builder zapBaseUrl(String url) { this.zapBaseUrl = url; return this; }
        public Builder apiKey(String key) { this.apiKey = key; return this; }
        public Builder pollIntervalMs(int ms) { this.pollIntervalMs = ms; return this; }
        public Builder timeoutMs(int ms) { this.timeoutMs = ms; return this; }
        public ZapConfig build() { return new ZapConfig(this); }
    }
}
