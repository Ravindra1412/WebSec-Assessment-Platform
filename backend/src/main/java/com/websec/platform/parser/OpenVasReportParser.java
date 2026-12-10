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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Streaming SAX parser for OpenVAS / Greenbone XML reports rooted at
 * &lt;report&gt; or &lt;get_reports_response&gt;.
 */
@Component
public class OpenVasReportParser implements ToolReportParser {

    @Override
    public AssessmentTool getSupportedTool() {
        return AssessmentTool.OPENVAS;
    }

    @Override
    public ReportParseOutcome parse(Path reportFile, ReportParseLimits limits) {
        OpenVasHandler handler = new OpenVasHandler(limits);
        try {
            XMLReader reader = ParserUtils.createSecureXmlReader();
            reader.setContentHandler(handler);
            try (InputStream in = Files.newInputStream(reportFile)) {
                reader.parse(new InputSource(in));
            }

            if (!handler.validRoot) {
                return new ReportParseOutcome(
                        ReportParsingStatus.FAILED,
                        "Unsupported OpenVAS XML structure: expected <report> or <get_reports_response> root element.",
                        List.of()
                );
            }

            List<ParsedFindingDraft> extracted = handler.findings;
            if (handler.truncatedByLimit || handler.skippedRecords > 0) {
                String msg = "OpenVAS XML parsed partially (" + extracted.size() + " findings extracted"
                        + (handler.truncatedByLimit ? "; max findings limit reached" : "")
                        + (handler.skippedRecords > 0 ? "; " + handler.skippedRecords + " incomplete results skipped" : "")
                        + ").";
                return new ReportParseOutcome(ReportParsingStatus.PARTIAL, msg, extracted);
            }

            String msg = extracted.isEmpty()
                    ? "OpenVAS XML parsed successfully; no <result> entries found."
                    : "OpenVAS XML parsed successfully (" + extracted.size() + " findings extracted).";
            return new ReportParseOutcome(ReportParsingStatus.PARSED, msg, extracted);
        } catch (SAXException | ParserConfigurationException | IOException ex) {
            return new ReportParseOutcome(
                    ReportParsingStatus.FAILED,
                    "Failed to parse OpenVAS XML report: " + ex.getMessage(),
                    List.of()
            );
        }
    }

    private static class OpenVasHandler extends DefaultHandler {
        private final ReportParseLimits limits;
        private final List<ParsedFindingDraft> findings = new ArrayList<>();
        private final StringBuilder textBuffer = new StringBuilder();

        private boolean checkedRoot = false;
        private boolean validRoot = false;
        private boolean truncatedByLimit = false;
        private int skippedRecords = 0;

        private boolean inResult = false;
        private boolean inNvt = false;
        private String resultId;
        private String resultName;
        private String nvtName;
        private String host;
        private String port;
        private String threat;
        private String cvssSeverity;
        private String family;
        private String description;
        private String cve;
        private String tags;

        OpenVasHandler(ReportParseLimits limits) {
            this.limits = limits;
        }

        @Override
        public void startElement(String uri, String localName, String qName, Attributes attrs) {
            String tag = localName != null && !localName.isEmpty() ? localName : qName;
            textBuffer.setLength(0);

            if (!checkedRoot) {
                checkedRoot = true;
                validRoot = "report".equalsIgnoreCase(tag) || "get_reports_response".equalsIgnoreCase(tag);
                return;
            }
            if (!validRoot) {
                return;
            }

            if ("result".equals(tag)) {
                resetResult(attrs.getValue("id"));
            } else if (inResult && "nvt".equals(tag)) {
                inNvt = true;
            } else if (inResult && inNvt && "ref".equals(tag)) {
                String refType = attrs.getValue("type");
                String refId = attrs.getValue("id");
                if ("cve".equalsIgnoreCase(refType) && cve == null) {
                    cve = ParserUtils.extractFirstCve(refId);
                }
            }
        }

        @Override
        public void characters(char[] ch, int start, int length) {
            if (inResult && textBuffer.length() < limits.maxEvidenceLength() * 2) {
                textBuffer.append(ch, start, length);
            }
        }

        @Override
        public void endElement(String uri, String localName, String qName) {
            if (!validRoot || !inResult) {
                return;
            }
            String tag = localName != null && !localName.isEmpty() ? localName : qName;
            String value = textBuffer.toString().trim();
            textBuffer.setLength(0);

            if (inNvt) {
                switch (tag) {
                    case "name" -> nvtName = value;
                    case "family" -> family = value;
                    case "cve" -> {
                        if (cve == null && !"NOCVE".equalsIgnoreCase(value)) {
                            cve = ParserUtils.extractFirstCve(value);
                        }
                    }
                    case "tags" -> tags = value;
                    case "nvt" -> inNvt = false;
                    default -> {
                        // Ignore other nvt tags
                    }
                }
                return;
            }

            switch (tag) {
                case "name" -> resultName = value;
                case "host" -> host = value;
                case "port" -> port = value;
                case "threat" -> threat = value;
                case "severity" -> cvssSeverity = value;
                case "description" -> description = value;
                case "result" -> {
                    finalizeResult();
                    inResult = false;
                }
                default -> {
                    // Ignore other result tags
                }
            }
        }

        private void resetResult(String idAttr) {
            inResult = true;
            inNvt = false;
            resultId = idAttr;
            resultName = null;
            nvtName = null;
            host = null;
            port = null;
            threat = null;
            cvssSeverity = null;
            family = null;
            description = null;
            cve = null;
            tags = null;
        }

        private void finalizeResult() {
            String title = ParserUtils.nonBlank(resultName, nvtName);
            if (title == null) {
                skippedRecords++;
                return;
            }
            if (findings.size() >= limits.maxFindings()) {
                truncatedByLimit = true;
                return;
            }

            String summary = extractTagField(tags, "summary");
            String impact = extractTagField(tags, "impact");
            String solution = extractTagField(tags, "solution");

            StringBuilder desc = new StringBuilder();
            if (summary != null) {
                desc.append(summary);
            }
            if (impact != null) {
                if (!desc.isEmpty()) {
                    desc.append("\n\n");
                }
                desc.append("Impact: ").append(impact);
            }
            if (desc.isEmpty()) {
                desc.append(ParserUtils.nonBlank(description, "Reported by OpenVAS vulnerability scan."));
            }

            String asset = buildAffectedAsset();

            findings.add(new ParsedFindingDraft(
                    ParserUtils.truncate(title, 255),
                    ParserUtils.truncate(desc.toString(), limits.maxFieldLength()),
                    resolveSeverity(cvssSeverity, threat),
                    ParserUtils.truncate(ParserUtils.nonBlank(family, "Vulnerability Scan"), 120),
                    ParserUtils.truncate(asset, 500),
                    ParserUtils.truncate(description, limits.maxEvidenceLength()),
                    ParserUtils.truncate(solution, limits.maxFieldLength()),
                    cve,
                    ParserUtils.truncate(resultId, 120)
            ));
        }

        private String buildAffectedAsset() {
            String h = ParserUtils.nonBlank(host, "unknown-host");
            if (port != null && !port.isBlank()) {
                return h + " (" + port.trim() + ")";
            }
            return h;
        }

        private String extractTagField(String rawTags, String key) {
            if (rawTags == null || rawTags.isBlank()) {
                return null;
            }
            String prefix = key + "=";
            for (String segment : rawTags.split("\\|")) {
                String trimmed = segment.trim();
                if (trimmed.toLowerCase(Locale.ROOT).startsWith(prefix)) {
                    String extracted = trimmed.substring(prefix.length()).trim();
                    return extracted.isEmpty() ? null : extracted;
                }
            }
            return null;
        }

        private FindingSeverity resolveSeverity(String cvss, String threatLevel) {
            if (cvss != null && !cvss.isBlank()) {
                try {
                    double score = Double.parseDouble(cvss.trim());
                    if (score >= 9.0) return FindingSeverity.CRITICAL;
                    if (score >= 7.0) return FindingSeverity.HIGH;
                    if (score >= 4.0) return FindingSeverity.MEDIUM;
                    if (score > 0.0) return FindingSeverity.LOW;
                    return FindingSeverity.INFORMATIONAL;
                } catch (NumberFormatException ignored) {
                    // Fall back to threat level
                }
            }

            if (threatLevel == null || threatLevel.isBlank()) {
                return FindingSeverity.INFORMATIONAL;
            }
            return switch (threatLevel.trim().toLowerCase(Locale.ROOT)) {
                case "critical", "alarm" -> FindingSeverity.CRITICAL;
                case "high" -> FindingSeverity.HIGH;
                case "medium" -> FindingSeverity.MEDIUM;
                case "low" -> FindingSeverity.LOW;
                default -> FindingSeverity.INFORMATIONAL;
            };
        }
    }
}
