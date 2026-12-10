package com.websec.platform.parser;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.ReportParsingStatus;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parser for documented SQLmap JSON output structures (such as sqlmapapi JSON data
 * or structured JSON vulnerability export objects/arrays).
 * Rejects unrecognized arbitrary JSON files without fabricating findings.
 */
@Component
public class SqlmapReportParser implements ToolReportParser {

    private static final ObjectMapper OBJECT_MAPPER = JsonMapper.builder().build();

    @Override
    public AssessmentTool getSupportedTool() {
        return AssessmentTool.SQLMAP;
    }

    @Override
    public ReportParseOutcome parse(Path reportFile, ReportParseLimits limits) {
        JsonNode root;
        try (InputStream in = Files.newInputStream(reportFile)) {
            root = OBJECT_MAPPER.readTree(in);
        } catch (JacksonException | IOException ex) {
            return new ReportParseOutcome(
                    ReportParsingStatus.FAILED,
                    "Failed to parse SQLmap JSON report: invalid JSON syntax.",
                    List.of()
            );
        }

        if (root == null || (!root.isObject() && !root.isArray())) {
            return new ReportParseOutcome(
                    ReportParsingStatus.FAILED,
                    "Unsupported SQLmap JSON structure: expected a JSON object or array.",
                    List.of()
            );
        }

        if (!isRecognizedSqlmapStructure(root)) {
            return new ReportParseOutcome(
                    ReportParsingStatus.FAILED,
                    "Unsupported JSON structure for SQLmap report. Expected SQLmap JSON fields such as 'data', 'results', 'vulnerabilities', or 'parameter'/'payload'.",
                    List.of()
            );
        }

        List<ParsedFindingDraft> findings = new ArrayList<>();
        ParseTracker tracker = new ParseTracker();
        String defaultTarget = textOrNull(root, "target");
        if (defaultTarget == null) {
            defaultTarget = textOrNull(root, "url");
        }
        if (defaultTarget == null && root.has("meta") && root.get("meta").isObject()) {
            defaultTarget = textOrNull(root.get("meta"), "url");
        }

        extractFromRoot(root, defaultTarget, findings, tracker, limits);

        if (tracker.truncatedByLimit || tracker.skippedRecords > 0) {
            String msg = "SQLmap JSON parsed partially (" + findings.size() + " findings extracted"
                    + (tracker.truncatedByLimit ? "; max findings limit reached" : "")
                    + (tracker.skippedRecords > 0 ? "; " + tracker.skippedRecords + " incomplete entries skipped" : "")
                    + ").";
            return new ReportParseOutcome(ReportParsingStatus.PARTIAL, msg, findings);
        }

        String msg = findings.isEmpty()
                ? "SQLmap JSON parsed successfully; no SQL injection entries reported."
                : "SQLmap JSON parsed successfully (" + findings.size() + " findings extracted).";
        return new ReportParseOutcome(ReportParsingStatus.PARSED, msg, findings);
    }

    private boolean isRecognizedSqlmapStructure(JsonNode root) {
        if (root.isObject()) {
            return root.has("data")
                    || root.has("results")
                    || root.has("vulnerabilities")
                    || root.has("findings")
                    || root.has("target")
                    || root.has("url")
                    || root.has("parameter")
                    || root.has("success");
        }
        if (root.isArray()) {
            if (root.isEmpty()) {
                return true;
            }
            for (JsonNode item : root) {
                if (item.isObject() && (item.has("parameter") || item.has("payload") || item.has("title") || item.has("type"))) {
                    return true;
                }
            }
        }
        return false;
    }

    private void extractFromRoot(
            JsonNode root,
            String defaultTarget,
            List<ParsedFindingDraft> findings,
            ParseTracker tracker,
            ReportParseLimits limits
    ) {
        if (root.isArray()) {
            extractFromArray(root, defaultTarget, findings, tracker, limits);
            return;
        }

        if (root.has("data") && root.get("data").isArray()) {
            extractFromArray(root.get("data"), defaultTarget, findings, tracker, limits);
        }
        if (root.has("results") && root.get("results").isArray()) {
            extractFromArray(root.get("results"), defaultTarget, findings, tracker, limits);
        }
        if (root.has("vulnerabilities") && root.get("vulnerabilities").isArray()) {
            extractFromArray(root.get("vulnerabilities"), defaultTarget, findings, tracker, limits);
        }
        if (root.has("findings") && root.get("findings").isArray()) {
            extractFromArray(root.get("findings"), defaultTarget, findings, tracker, limits);
        }

        if (root.has("parameter") && (root.has("payload") || root.has("data"))) {
            extractSingleFindingObject(root, defaultTarget, findings, tracker, limits);
        }
    }

    private void extractFromArray(
            JsonNode arrayNode,
            String defaultTarget,
            List<ParsedFindingDraft> findings,
            ParseTracker tracker,
            ReportParseLimits limits
    ) {
        for (JsonNode entry : arrayNode) {
            if (findings.size() >= limits.maxFindings()) {
                tracker.truncatedByLimit = true;
                return;
            }
            if (!entry.isObject()) {
                tracker.skippedRecords++;
                continue;
            }

            // SQLmap REST API / --report-json format: { "type": 1, "value": [ { "place": "GET", "parameter": "id", "data": ... } ] }
            if (entry.has("type") && entry.has("value") && entry.get("type").isNumber()) {
                int entryType = entry.get("type").asInt(-1);
                if (entryType != 1) {
                    // Only type 1 (TECHNIQUES) carries SQLi findings; types like TARGET (0) or DBMS_FINGERPRINT (2) are metadata.
                    continue;
                }
                JsonNode val = entry.get("value");
                if (val.isArray()) {
                    extractFromArray(val, defaultTarget, findings, tracker, limits);
                    continue;
                } else if (val.isObject()) {
                    extractSingleFindingObject(val, defaultTarget, findings, tracker, limits);
                    continue;
                }
            }

            extractSingleFindingObject(entry, defaultTarget, findings, tracker, limits);
        }
    }

    private void extractSingleFindingObject(
            JsonNode obj,
            String defaultTarget,
            List<ParsedFindingDraft> findings,
            ParseTracker tracker,
            ReportParseLimits limits
    ) {
        if (findings.size() >= limits.maxFindings()) {
            tracker.truncatedByLimit = true;
            return;
        }

        String place = textOrNull(obj, "place");
        String parameter = textOrNull(obj, "parameter");
        String dbms = textOrNull(obj, "dbms");
        String url = textOrNull(obj, "url");
        if (url == null) {
            url = defaultTarget;
        }
        String explicitTitle = textOrNull(obj, "title");
        String explicitPayload = textOrNull(obj, "payload");
        String explicitSeverity = textOrNull(obj, "severity");
        String explicitDescription = textOrNull(obj, "description");
        String explicitRecommendation = textOrNull(obj, "recommendation");
        String cve = ParserUtils.extractFirstCve(textOrNull(obj, "cve"));

        // Nested SQLmap technique map (dict) or sanitized list (--report-json)
        if (obj.has("data") && obj.get("data").isObject()) {
            for (Map.Entry<String, JsonNode> techEntry : obj.get("data").properties()) {
                if (findings.size() >= limits.maxFindings()) {
                    tracker.truncatedByLimit = true;
                    return;
                }
                JsonNode tech = techEntry.getValue();
                if (!tech.isObject()) {
                    continue;
                }
                extractTechniqueEntry(
                        techEntry.getKey(), tech, explicitTitle, place, parameter, dbms, url,
                        explicitPayload, explicitSeverity, explicitDescription, explicitRecommendation,
                        cve, findings, tracker, limits
                );
            }
            return;
        }

        if (obj.has("data") && obj.get("data").isArray()) {
            int index = 1;
            for (JsonNode tech : obj.get("data")) {
                if (findings.size() >= limits.maxFindings()) {
                    tracker.truncatedByLimit = true;
                    return;
                }
                if (!tech.isObject()) {
                    continue;
                }
                extractTechniqueEntry(
                        String.valueOf(index++), tech, explicitTitle, place, parameter, dbms, url,
                        explicitPayload, explicitSeverity, explicitDescription, explicitRecommendation,
                        cve, findings, tracker, limits
                );
            }
            return;
        }

        addSqlmapDraft(
                explicitTitle,
                null,
                place,
                parameter,
                dbms,
                url,
                explicitPayload,
                explicitSeverity,
                explicitDescription,
                explicitRecommendation,
                cve,
                textOrNull(obj, "id"),
                findings,
                tracker,
                limits
        );
    }

    private void extractTechniqueEntry(
            String key,
            JsonNode tech,
            String explicitTitle,
            String place,
            String parameter,
            String dbms,
            String url,
            String explicitPayload,
            String explicitSeverity,
            String explicitDescription,
            String explicitRecommendation,
            String cve,
            List<ParsedFindingDraft> findings,
            ParseTracker tracker,
            ReportParseLimits limits
    ) {
        String techName = textOrNull(tech, "technique");
        String techTitle = textOrNull(tech, "title");
        String techPayload = textOrNull(tech, "payload");
        addSqlmapDraft(
                techTitle != null ? techTitle : explicitTitle,
                techName,
                place,
                parameter,
                dbms,
                url,
                techPayload != null ? techPayload : explicitPayload,
                explicitSeverity,
                explicitDescription,
                explicitRecommendation,
                cve,
                key,
                findings,
                tracker,
                limits
        );
    }

    private void addSqlmapDraft(
            String rawTitle,
            String technique,
            String place,
            String parameter,
            String dbms,
            String url,
            String payload,
            String explicitSeverity,
            String explicitDescription,
            String explicitRecommendation,
            String cve,
            String externalId,
            List<ParsedFindingDraft> findings,
            ParseTracker tracker,
            ReportParseLimits limits
    ) {
        if (rawTitle == null && payload == null) {
            tracker.skippedRecords++;
            return;
        }

        String title;
        if (rawTitle != null && parameter != null) {
            title = "SQL Injection (" + parameter + "): " + rawTitle;
        } else if (rawTitle != null) {
            title = rawTitle;
        } else {
            title = "Potential SQL Injection in parameter '" + parameter + "'";
        }

        String asset = buildAsset(url, place, parameter);

        StringBuilder desc = new StringBuilder();
        if (explicitDescription != null) {
            desc.append(explicitDescription);
        } else {
            desc.append("SQLmap JSON report indicates a potential SQL injection vector");
            if (parameter != null) {
                desc.append(" on parameter '").append(parameter).append("'");
            }
            if (place != null) {
                desc.append(" (").append(place).append(")");
            }
            if (dbms != null) {
                desc.append(" targeting DBMS ").append(dbms);
            }
            desc.append(". Requires manual analyst confirmation.");
        }

        StringBuilder evidence = new StringBuilder();
        if (technique != null) evidence.append("Technique: ").append(technique).append("\n");
        if (place != null) evidence.append("Place: ").append(place).append("\n");
        if (parameter != null) evidence.append("Parameter: ").append(parameter).append("\n");
        if (dbms != null) evidence.append("DBMS: ").append(dbms).append("\n");
        if (payload != null) evidence.append("Payload: ").append(payload);

        String recommendation = explicitRecommendation != null
                ? explicitRecommendation
                : "Use parameterized queries (prepared statements) and strict server-side input validation for all user-supplied parameters.";

        findings.add(new ParsedFindingDraft(
                ParserUtils.truncate(title, 255),
                ParserUtils.truncate(desc.toString(), limits.maxFieldLength()),
                resolveSeverity(explicitSeverity),
                "SQL Injection",
                ParserUtils.truncate(asset, 500),
                ParserUtils.truncate(evidence.toString(), limits.maxEvidenceLength()),
                ParserUtils.truncate(recommendation, limits.maxFieldLength()),
                cve,
                ParserUtils.truncate(externalId, 120)
        ));
    }

    private String buildAsset(String url, String place, String parameter) {
        String base = ParserUtils.nonBlank(url, "Target endpoint");
        if (parameter != null && place != null) {
            return base + " [" + place + " " + parameter + "]";
        }
        if (parameter != null) {
            return base + " [param: " + parameter + "]";
        }
        return base;
    }

    private FindingSeverity resolveSeverity(String explicit) {
        if (explicit == null || explicit.isBlank()) {
            // Verified SQLmap injection entries represent high-risk flaws unless explicitly scored otherwise
            return FindingSeverity.HIGH;
        }
        return switch (explicit.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> FindingSeverity.CRITICAL;
            case "high" -> FindingSeverity.HIGH;
            case "medium" -> FindingSeverity.MEDIUM;
            case "low" -> FindingSeverity.LOW;
            default -> FindingSeverity.INFORMATIONAL;
        };
    }

    private String textOrNull(JsonNode node, String field) {
        if (node == null || !node.has(field) || node.get(field).isNull()) {
            return null;
        }
        JsonNode val = node.get(field);
        if (val.isValueNode()) {
            String str = val.asString().trim();
            return str.isEmpty() ? null : str;
        }
        return null;
    }

    private static class ParseTracker {
        boolean truncatedByLimit = false;
        int skippedRecords = 0;
    }
}
