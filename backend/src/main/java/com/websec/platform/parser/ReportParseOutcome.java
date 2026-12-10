package com.websec.platform.parser;

import com.websec.platform.entity.ReportParsingStatus;

import java.util.List;

/**
 * Result produced by parsing an uploaded security-tool report.
 */
public record ReportParseOutcome(
        ReportParsingStatus status,
        String message,
        List<ParsedFindingDraft> findings
) {
}
