package com.websec.platform.parser;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.Finding;
import com.websec.platform.entity.FindingSourceType;
import com.websec.platform.entity.FindingStatus;
import com.websec.platform.entity.Report;
import com.websec.platform.entity.ReportParsingStatus;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import com.websec.platform.service.FingerprintUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Coordinates tool-specific report parsers and saves extracted findings without duplicates.
 * Never marks assessments Completed, never parses Wireshark captures into findings, and never executes tools.
 */
@Service
public class ReportParserService {

    private static final Logger log = LoggerFactory.getLogger(ReportParserService.class);

    private final Map<AssessmentTool, ToolReportParser> parsersByTool = new EnumMap<>(AssessmentTool.class);
    private final FindingRepository findingRepository;
    private final ReportRepository reportRepository;
    private final ReportParseLimits limits;

    public ReportParserService(
            List<ToolReportParser> parsers,
            FindingRepository findingRepository,
            ReportRepository reportRepository,
            @Value("${app.reports.max-findings-per-report:500}") int maxFindings,
            @Value("${app.reports.max-field-length:2000}") int maxFieldLength,
            @Value("${app.reports.max-evidence-length:4000}") int maxEvidenceLength
    ) {
        for (ToolReportParser parser : parsers) {
            this.parsersByTool.put(parser.getSupportedTool(), parser);
        }
        this.findingRepository = findingRepository;
        this.reportRepository = reportRepository;
        this.limits = new ReportParseLimits(maxFindings, maxFieldLength, maxEvidenceLength);
    }

    @Transactional
    public Report parseAndPersistFindings(Report report, Path storedFilePath) {
        if (report.getTool() == AssessmentTool.WIRESHARK) {
            report.setParsingStatus(ReportParsingStatus.NOT_APPLICABLE);
            report.setParsingMessage(
                    "Wireshark packet captures are stored as assessment evidence. Create manual findings after analyst review.");
            report.setExtractedFindingCount(0);
            report.setParsedAt(null);
            return reportRepository.save(report);
        }

        ToolReportParser parser = parsersByTool.get(report.getTool());
        if (parser == null) {
            report.setParsingStatus(ReportParsingStatus.FAILED);
            report.setParsingMessage("No parser adapter is configured for " + report.getTool().getDisplayName() + ".");
            report.setExtractedFindingCount(0);
            report.setParsedAt(LocalDateTime.now());
            return reportRepository.save(report);
        }

        ReportParseOutcome outcome;
        try {
            outcome = parser.parse(storedFilePath, limits);
        } catch (RuntimeException ex) {
            log.warn("Unexpected error parsing report ID {}", report.getId(), ex);
            report.setParsingStatus(ReportParsingStatus.FAILED);
            report.setParsingMessage(ParserUtils.truncate(
                    "Report parsing failed: " + ex.getMessage(), 500));
            report.setExtractedFindingCount(0);
            report.setParsedAt(LocalDateTime.now());
            return reportRepository.save(report);
        }

        int savedCount = 0;
        if (outcome.status() == ReportParsingStatus.PARSED || outcome.status() == ReportParsingStatus.PARTIAL) {
            savedCount = persistUniqueFindings(report, outcome.findings());
        }

        report.setParsingStatus(outcome.status());
        report.setParsingMessage(ParserUtils.truncate(outcome.message(), 500));
        report.setExtractedFindingCount(savedCount);
        report.setParsedAt(LocalDateTime.now());
        return reportRepository.save(report);
    }

    private int persistUniqueFindings(Report report, List<ParsedFindingDraft> drafts) {
        Long assessmentId = report.getAssessment().getId();
        Long reportId = report.getId();
        Set<String> seenInBatch = new HashSet<>();
        int inserted = 0;

        for (ParsedFindingDraft draft : drafts) {
            String fingerprint = FingerprintUtils.computeImportedFingerprint(
                    report.getTool(),
                    draft.externalFindingId(),
                    draft.category(),
                    draft.title(),
                    draft.affectedAsset(),
                    draft.evidence()
            );

            if (!seenInBatch.add(fingerprint)) {
                continue;
            }
            if (findingRepository.existsByAssessmentIdAndReportIdAndFingerprint(assessmentId, reportId, fingerprint)) {
                continue;
            }

            Finding finding = new Finding();
            finding.setAssessment(report.getAssessment());
            finding.setReport(report);
            finding.setTitle(draft.title());
            finding.setDescription(draft.description());
            finding.setSeverity(draft.severity());
            finding.setCategory(draft.category());
            finding.setAffectedAsset(draft.affectedAsset());
            finding.setEvidence(draft.evidence());
            finding.setRecommendation(draft.recommendation());
            finding.setCveId(draft.cveId());
            finding.setSourceType(FindingSourceType.IMPORTED);
            finding.setExternalFindingId(draft.externalFindingId());
            finding.setFingerprint(fingerprint);
            finding.setStatus(FindingStatus.OPEN);

            findingRepository.save(finding);
            inserted++;
        }
        return inserted;
    }
}
