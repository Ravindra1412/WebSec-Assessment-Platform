package com.websec.platform.parser;

import com.websec.platform.entity.AssessmentTool;

import java.nio.file.Path;

/**
 * Common adapter interface for parsing reports produced by an approved security tool.
 */
public interface ToolReportParser {

    AssessmentTool getSupportedTool();

    ReportParseOutcome parse(Path reportFile, ReportParseLimits limits);
}
