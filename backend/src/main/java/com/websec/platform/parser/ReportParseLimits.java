package com.websec.platform.parser;

/**
 * Resource bounds applied to report parsing to prevent memory exhaustion or oversized fields.
 */
public record ReportParseLimits(
        int maxFindings,
        int maxFieldLength,
        int maxEvidenceLength
) {
}
