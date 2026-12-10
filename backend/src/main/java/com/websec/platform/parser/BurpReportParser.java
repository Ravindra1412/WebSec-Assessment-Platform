package com.websec.platform.parser;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.ReportParsingStatus;
import org.springframework.stereotype.Component;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * Streaming SAX parser for Burp Suite XML issue exports rooted at &lt;issues&gt;.
 */
@Component
public class BurpReportParser implements ToolReportParser {

    @Override
    public AssessmentTool getSupportedTool() {
        return AssessmentTool.BURP_SUITE;
    }

    @Override
    public ReportParseOutcome parse(Path reportFile, ReportParseLimits limits) {
        BurpHandler handler = new BurpHandler(limits);
        try {
            XMLReader reader = ParserUtils.createSecureXmlReader();
            reader.setContentHandler(handler);
            try (InputStream in = Files.newInputStream(reportFile)) {
                reader.parse(new InputSource(in));
            }

            if (!handler.validRoot) {
                return new ReportParseOutcome(
                        ReportParsingStatus.FAILED,
                        "Unsupported Burp Suite XML structure: expected <issues> root element.",
                        List.of()
                );
            }

            List<ParsedFindingDraft> extracted = handler.findings;
            if (handler.truncatedByLimit || handler.skippedRecords > 0) {
                String msg = "Burp Suite XML parsed partially (" + extracted.size() + " findings extracted"
                        + (handler.truncatedByLimit ? "; max findings limit reached" : "")
                        + (handler.skippedRecords > 0 ? "; " + handler.skippedRecords + " incomplete issues skipped" : "")
                        + ").";
                return new ReportParseOutcome(ReportParsingStatus.PARTIAL, msg, extracted);
            }

            String msg = extracted.isEmpty()
                    ? "Burp Suite XML parsed successfully; no <issue> entries found."
                    : "Burp Suite XML parsed successfully (" + extracted.size() + " findings extracted).";
            return new ReportParseOutcome(ReportParsingStatus.PARSED, msg, extracted);
        } catch (SAXException | ParserConfigurationException | IOException ex) {
            return new ReportParseOutcome(
                    ReportParsingStatus.FAILED,
                    "Failed to parse Burp Suite XML report: " + ex.getMessage(),
                    List.of()
            );
        }
    }

    private static class BurpHandler extends DefaultHandler {
        private final ReportParseLimits limits;
        private final List<ParsedFindingDraft> findings = new ArrayList<>();
        private final StringBuilder textBuffer = new StringBuilder();

        private boolean checkedRoot = false;
        private boolean validRoot = false;
        private boolean truncatedByLimit = false;
        private int skippedRecords = 0;

        private boolean inIssue = false;
        private String serialNumber;
        private String issueType;
        private String name;
        private String host;
        private String path;
        private String location;
        private String severity;
        private String confidence;
        private String issueBackground;
        private String issueDetail;
        private String remediationBackground;
        private String remediationDetail;
        private String classifications;
        private String requestSnippet;
        private String responseSnippet;
        private boolean currentRequestBase64 = false;
        private boolean currentResponseBase64 = false;

        BurpHandler(ReportParseLimits limits) {
            this.limits = limits;
        }

        @Override
        public void startElement(String uri, String localName, String qName, Attributes attrs) {
            String tag = localName != null && !localName.isEmpty() ? localName : qName;
            textBuffer.setLength(0);

            if (!checkedRoot) {
                checkedRoot = true;
                validRoot = "issues".equalsIgnoreCase(tag);
                return;
            }
            if (!validRoot) {
                return;
            }

            if ("issue".equals(tag)) {
                resetIssue();
            } else if (inIssue && "request".equals(tag)) {
                currentRequestBase64 = "true".equalsIgnoreCase(attrs.getValue("base64"));
            } else if (inIssue && "response".equals(tag)) {
                currentResponseBase64 = "true".equalsIgnoreCase(attrs.getValue("base64"));
            }
        }

        @Override
        public void characters(char[] ch, int start, int length) {
            if (inIssue && textBuffer.length() < limits.maxEvidenceLength() * 2) {
                textBuffer.append(ch, start, length);
            }
        }

        @Override
        public void endElement(String uri, String localName, String qName) {
            if (!validRoot || !inIssue) {
                return;
            }
            String tag = localName != null && !localName.isEmpty() ? localName : qName;
            String value = textBuffer.toString().trim();
            textBuffer.setLength(0);

            switch (tag) {
                case "serialNumber" -> serialNumber = value;
                case "type" -> issueType = value;
                case "name" -> name = value;
                case "host" -> host = value;
                case "path" -> path = value;
                case "location" -> location = value;
                case "severity" -> severity = value;
                case "confidence" -> confidence = value;
                case "issueBackground" -> issueBackground = value;
                case "issueDetail" -> issueDetail = value;
                case "remediationBackground" -> remediationBackground = value;
                case "remediationDetail" -> remediationDetail = value;
                case "vulnerabilityClassifications" -> classifications = value;
                case "request" -> {
                    if (requestSnippet == null && !value.isBlank()) {
                        requestSnippet = decodeMaybeBase64(value, currentRequestBase64);
                    }
                }
                case "response" -> {
                    if (responseSnippet == null && !value.isBlank()) {
                        responseSnippet = decodeMaybeBase64(value, currentResponseBase64);
                    }
                }
                case "issue" -> {
                    finalizeIssue();
                    inIssue = false;
                }
                default -> {
                    // Ignore unhandled nested tags
                }
            }
        }

        private void resetIssue() {
            inIssue = true;
            serialNumber = null;
            issueType = null;
            name = null;
            host = null;
            path = null;
            location = null;
            severity = null;
            confidence = null;
            issueBackground = null;
            issueDetail = null;
            remediationBackground = null;
            remediationDetail = null;
            classifications = null;
            requestSnippet = null;
            responseSnippet = null;
            currentRequestBase64 = false;
            currentResponseBase64 = false;
        }

        private void finalizeIssue() {
            if (name == null || name.isBlank()) {
                skippedRecords++;
                return;
            }
            if (findings.size() >= limits.maxFindings()) {
                truncatedByLimit = true;
                return;
            }

            String detailText = ParserUtils.stripHtml(issueDetail);
            String backgroundText = ParserUtils.stripHtml(issueBackground);
            StringBuilder desc = new StringBuilder();
            if (detailText != null) {
                desc.append(detailText);
            }
            if (backgroundText != null) {
                if (!desc.isEmpty()) {
                    desc.append("\n\n");
                }
                desc.append(backgroundText);
            }
            if (confidence != null && !confidence.isBlank()) {
                if (!desc.isEmpty()) {
                    desc.append("\n\n");
                }
                desc.append("Burp Confidence: ").append(confidence);
            }
            if (desc.isEmpty()) {
                desc.append("Reported by Burp Suite for ").append(buildAffectedAsset()).append(".");
            }

            String remDetail = ParserUtils.stripHtml(remediationDetail);
            String remBg = ParserUtils.stripHtml(remediationBackground);
            StringBuilder recommendation = new StringBuilder();
            if (remDetail != null) {
                recommendation.append(remDetail);
            }
            if (remBg != null) {
                if (!recommendation.isEmpty()) {
                    recommendation.append("\n\n");
                }
                recommendation.append(remBg);
            }

            StringBuilder evidence = new StringBuilder();
            if (location != null && !location.isBlank()) {
                evidence.append("Location: ").append(location).append("\n");
            }
            if (requestSnippet != null) {
                evidence.append("Request snippet:\n").append(requestSnippet).append("\n");
            }
            if (responseSnippet != null) {
                evidence.append("Response snippet:\n").append(responseSnippet);
            }

            String cve = ParserUtils.extractFirstCve(classifications);
            if (cve == null) {
                cve = ParserUtils.extractFirstCve(detailText);
            }

            String category = issueType != null && !issueType.isBlank()
                    ? "Burp Type " + issueType
                    : "Web Application Security";

            findings.add(new ParsedFindingDraft(
                    ParserUtils.truncate(name, 255),
                    ParserUtils.truncate(desc.toString(), limits.maxFieldLength()),
                    mapSeverity(severity),
                    ParserUtils.truncate(category, 120),
                    ParserUtils.truncate(buildAffectedAsset(), 500),
                    ParserUtils.truncate(evidence.toString(), limits.maxEvidenceLength()),
                    ParserUtils.truncate(recommendation.toString(), limits.maxFieldLength()),
                    cve,
                    ParserUtils.truncate(serialNumber, 120)
            ));
        }

        private String buildAffectedAsset() {
            String h = host != null ? host.trim() : "";
            String p = path != null ? path.trim() : "";
            String l = location != null ? location.trim() : "";
            if (!h.isEmpty() && !p.isEmpty()) {
                return h + p;
            }
            if (!h.isEmpty()) {
                return h;
            }
            if (!p.isEmpty()) {
                return p;
            }
            return !l.isEmpty() ? l : "Unspecified host/path";
        }

        private String decodeMaybeBase64(String value, boolean isBase64) {
            if (!isBase64) {
                return ParserUtils.truncate(value, limits.maxEvidenceLength() / 2);
            }
            try {
                byte[] decoded = Base64.getDecoder().decode(value.replaceAll("\\s+", ""));
                return ParserUtils.truncate(new String(decoded, StandardCharsets.UTF_8), limits.maxEvidenceLength() / 2);
            } catch (IllegalArgumentException ex) {
                return ParserUtils.truncate(value, limits.maxEvidenceLength() / 2);
            }
        }

        private FindingSeverity mapSeverity(String raw) {
            if (raw == null || raw.isBlank()) {
                return FindingSeverity.INFORMATIONAL;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "critical" -> FindingSeverity.CRITICAL;
                case "high" -> FindingSeverity.HIGH;
                case "medium" -> FindingSeverity.MEDIUM;
                case "low" -> FindingSeverity.LOW;
                default -> FindingSeverity.INFORMATIONAL;
            };
        }
    }
}
