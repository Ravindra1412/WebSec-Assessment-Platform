package com.websec.platform.service;

import com.websec.platform.dto.AssessmentSummaryResponse;
import com.websec.platform.dto.AssessmentSummaryResponse.AssessmentInfo;
import com.websec.platform.dto.AssessmentSummaryResponse.FindingStatistics;
import com.websec.platform.dto.AssessmentSummaryResponse.FindingSummaryItem;
import com.websec.platform.dto.AssessmentSummaryResponse.TargetSummary;
import com.websec.platform.dto.AssessmentSummaryResponse.UploadedReportSummary;
import com.websec.platform.exception.ReportStorageException;
import org.openpdf.text.Chunk;
import org.openpdf.text.Document;
import org.openpdf.text.DocumentException;
import org.openpdf.text.Element;
import org.openpdf.text.Font;
import org.openpdf.text.FontFactory;
import org.openpdf.text.PageSize;
import org.openpdf.text.Paragraph;
import org.openpdf.text.Phrase;
import org.openpdf.text.Rectangle;
import org.openpdf.text.SplitCharacter;
import org.openpdf.text.pdf.ColumnText;
import org.openpdf.text.pdf.PdfContentByte;
import org.openpdf.text.pdf.PdfPCell;
import org.openpdf.text.pdf.PdfPTable;
import org.openpdf.text.pdf.PdfPageEventHelper;
import org.openpdf.text.pdf.PdfWriter;
import org.springframework.stereotype.Service;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Generates multi-page academic cybersecurity PDF reports from consolidated assessment summaries.
 * Uses OpenPDF (LGPL/MPL) and never embeds raw PCAP binary bytes, storage paths, or secrets.
 */
@Service
public class AssessmentPdfExportService {

    private static final DateTimeFormatter DISPLAY_DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final Color BRAND_DARK = new Color(15, 23, 42);
    private static final Color BRAND_ACCENT = new Color(2, 132, 199);
    private static final Color HEADER_BG = new Color(30, 41, 59);
    private static final Color SUBTLE_BG = new Color(241, 245, 249);
    private static final Color BORDER_GRAY = new Color(203, 213, 225);
    private static final Color MUTED_TEXT = new Color(71, 85, 105);

    private static final Font BRAND_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 24, BRAND_ACCENT);
    private static final Font COVER_TITLE_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 20, BRAND_DARK);
    private static final Font COVER_SUB_FONT = FontFactory.getFont(FontFactory.HELVETICA, 12, MUTED_TEXT);
    private static final Font SECTION_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, BRAND_DARK);
    private static final Font SUBHEAD_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 11, BRAND_DARK);
    private static final Font TABLE_HEAD_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.WHITE);
    private static final Font COMPACT_TABLE_HEAD_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 8.5f, Color.WHITE);
    private static final Font BODY_FONT = FontFactory.getFont(FontFactory.HELVETICA, 9.5f, Color.BLACK);
    private static final Font EVIDENCE_BODY_FONT = FontFactory.getFont(FontFactory.HELVETICA, 8.5f, Color.BLACK);
    private static final Font BODY_BOLD_FONT = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9.5f, BRAND_DARK);
    private static final Font MONO_FONT = FontFactory.getFont(FontFactory.COURIER, 8.5f, BRAND_DARK);
    private static final Font SMALL_MUTED_FONT = FontFactory.getFont(FontFactory.HELVETICA, 8.5f, MUTED_TEXT);

    private static final SplitCharacter WRAP_SPLIT_CHARACTER = (start, current, end, cc, ck) -> {
        if (current < 0 || current >= cc.length) {
            return false;
        }
        char ch = cc[current];
        return Character.isWhitespace(ch)
                || ch == '-'
                || ch == '_'
                || ch == '.'
                || ch == '/'
                || ch == ','
                || ch == ':'
                || ch == ';';
    };

    public byte[] exportPdf(AssessmentSummaryResponse summary) {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            Document document = new Document(PageSize.A4, 42, 42, 52, 54);
            PdfWriter writer = PdfWriter.getInstance(document, baos);
            writer.setPageEvent(new FooterPageEvent(summary.assessment().id()));

            document.open();
            addCoverPage(document, summary);
            document.newPage();

            addExecutiveSummary(document, summary);
            addSeverityAndStatusDistribution(document, summary.statistics());
            addAssessmentAndTargetDetails(document, summary);
            addUploadedEvidenceSection(document, summary.uploadedReports());
            addFindingsSection(document, summary.findings());
            addConclusionSection(document, summary);

            document.close();
            return baos.toByteArray();
        } catch (Exception ex) {
            throw new ReportStorageException("Failed to generate PDF report.", ex);
        }
    }

    private void addCoverPage(Document document, AssessmentSummaryResponse summary) throws DocumentException {
        Paragraph brand = new Paragraph("WebSec", BRAND_FONT);
        brand.setSpacingBefore(60);
        brand.setSpacingAfter(8);
        document.add(brand);

        Paragraph frameworkTitle = new Paragraph(
                "Web Application Vulnerability Assessment and Penetration Testing Framework",
                COVER_TITLE_FONT
        );
        frameworkTitle.setSpacingAfter(10);
        document.add(frameworkTitle);

        Paragraph subtitle = new Paragraph(
                "Consolidated Security Assessment & Evidence Report",
                COVER_SUB_FONT
        );
        subtitle.setSpacingAfter(28);
        document.add(subtitle);

        PdfPTable coverMeta = new PdfPTable(new float[]{1.4f, 3.0f});
        coverMeta.setWidthPercentage(100);
        coverMeta.setSpacingAfter(26);

        addKeyValueRow(coverMeta, "Assessment ID", "#" + summary.assessment().id());
        addKeyValueRow(coverMeta, "Assessment Name", summary.assessment().assessmentName());
        addKeyValueRow(coverMeta, "Target Name", summary.target().targetName());
        addKeyValueRow(coverMeta, "Target URL", summary.target().targetUrl());
        addKeyValueRow(coverMeta, "Environment", summary.target().environmentType().getDisplayName());
        addKeyValueRow(coverMeta, "Generated Timestamp", formatTimestamp(summary.generatedAt()));
        document.add(coverMeta);

        PdfPTable noticeBox = new PdfPTable(1);
        noticeBox.setWidthPercentage(100);
        PdfPCell cell = new PdfPCell();
        cell.setBackgroundColor(SUBTLE_BG);
        cell.setBorderColor(BORDER_GRAY);
        cell.setPadding(12);
        Paragraph noticeHeading = new Paragraph("Academic Scope & Authorization Notice", SUBHEAD_FONT);
        noticeHeading.setSpacingAfter(6);
        cell.addElement(noticeHeading);
        cell.addElement(new Paragraph(safeText(summary.disclaimer()), BODY_FONT));
        noticeBox.addCell(cell);
        document.add(noticeBox);
    }

    private void addExecutiveSummary(Document document, AssessmentSummaryResponse summary) throws DocumentException {
        addSectionHeading(document, "1. Executive Summary");

        AssessmentInfo assessment = summary.assessment();
        TargetSummary target = summary.target();
        FindingStatistics stats = summary.statistics();

        String overview = String.format(
                "This report summarizes assessment #%d (%s) targeting %s (%s) in the %s environment. "
                        + "The assessment is configured with tool %s under %s mode (current workflow status: %s). "
                        + "A total of %d associated report/evidence artifact(s) (manually uploaded reports or automatically generated direct tool outputs) "
                        + "and %d vulnerability finding(s) (imported and/or manual) are currently recorded in the database.",
                assessment.id(),
                safeText(assessment.assessmentName()),
                safeText(target.targetName()),
                safeText(target.targetUrl()),
                target.environmentType().getDisplayName(),
                assessment.assessmentTool().getDisplayName(),
                assessment.assessmentMode().getDisplayName(),
                assessment.status().getDisplayName(),
                summary.uploadedReports().size(),
                stats.totalFindings()
        );

        Paragraph p = new Paragraph(overview, BODY_FONT);
        p.setSpacingAfter(10);
        document.add(p);
    }

    private void addSeverityAndStatusDistribution(Document document, FindingStatistics stats) throws DocumentException {
        addSectionHeading(document, "2. Severity and Status Distribution");

        PdfPTable sevTable = new PdfPTable(new float[]{2.5f, 1.0f});
        sevTable.setWidthPercentage(100);
        sevTable.setHeaderRows(1);
        sevTable.setSpacingAfter(12);

        addHeaderCell(sevTable, "Severity Level");
        addHeaderCell(sevTable, "Recorded Count");
        addKeyValueRow(sevTable, "Critical", String.valueOf(stats.criticalCount()));
        addKeyValueRow(sevTable, "High", String.valueOf(stats.highCount()));
        addKeyValueRow(sevTable, "Medium", String.valueOf(stats.mediumCount()));
        addKeyValueRow(sevTable, "Low", String.valueOf(stats.lowCount()));
        addKeyValueRow(sevTable, "Informational", String.valueOf(stats.informationalCount()));
        addKeyValueRow(sevTable, "Total Findings", String.valueOf(stats.totalFindings()));
        document.add(sevTable);

        PdfPTable statusTable = new PdfPTable(new float[]{2.5f, 1.0f});
        statusTable.setWidthPercentage(100);
        statusTable.setHeaderRows(1);
        statusTable.setSpacingAfter(16);

        addHeaderCell(statusTable, "Finding Status Category");
        addHeaderCell(statusTable, "Count");
        addKeyValueRow(statusTable, "Open", String.valueOf(stats.openCount()));
        addKeyValueRow(statusTable, "In Progress (Confirmed)", String.valueOf(stats.inProgressCount()));
        addKeyValueRow(statusTable, "Resolved (Fixed / Accepted Risk)", String.valueOf(stats.resolvedCount()));
        addKeyValueRow(statusTable, "False Positive", String.valueOf(stats.falsePositiveCount()));
        document.add(statusTable);
    }

    private void addAssessmentAndTargetDetails(Document document, AssessmentSummaryResponse summary) throws DocumentException {
        addSectionHeading(document, "3. Assessment and Target Details");

        TargetSummary target = summary.target();
        AssessmentInfo assessment = summary.assessment();

        PdfPTable table = new PdfPTable(new float[]{1.6f, 3.0f});
        table.setWidthPercentage(100);
        table.setSpacingAfter(16);

        addKeyValueRow(table, "Target Name", target.targetName());
        addKeyValueRow(table, "Target URL", target.targetUrl());
        addKeyValueRow(table, "Environment Type", target.environmentType().getDisplayName());
        addKeyValueRow(
                table,
                "Authorization Confirmation",
                (Boolean.TRUE.equals(target.authorizationConfirmed()) ? "Confirmed" : "Unconfirmed")
                        + " (" + target.authorizationDeclarationNote() + ")"
        );
        addKeyValueRow(table, "Assessment ID", "#" + assessment.id());
        addKeyValueRow(table, "Assessment Tool", assessment.assessmentTool().getDisplayName());
        addKeyValueRow(table, "Assessment Mode", assessment.assessmentMode().getDisplayName());
        addKeyValueRow(table, "Assessment Status", assessment.status().getDisplayName());
        addKeyValueRow(table, "Created At", formatTimestampOrUnavailable(assessment.createdAt()));
        addKeyValueRow(table, "Started At", formatTimestampOrUnavailable(assessment.startedAt()));
        addKeyValueRow(table, "Completed At", formatTimestampOrUnavailable(assessment.completedAt()));
        addKeyValueRow(table, "Last Updated", formatTimestampOrUnavailable(assessment.updatedAt()));
        addKeyValueRow(
                table,
                "Assessment Description",
                assessment.description() != null ? assessment.description() : "No description provided."
        );
        document.add(table);
    }

    private void addUploadedEvidenceSection(Document document, List<UploadedReportSummary> reports) throws DocumentException {
        addSectionHeading(document, "4. Report and Evidence Artifacts");

        if (reports.isEmpty()) {
            Paragraph empty = new Paragraph(
                    "No manually uploaded scanner reports, direct execution outputs, or capture files have been recorded for this assessment.",
                    BODY_FONT);
            empty.setSpacingAfter(14);
            document.add(empty);
            return;
        }

        PdfPTable table = new PdfPTable(new float[]{0.60f, 2.15f, 1.05f, 1.35f, 1.20f, 1.45f, 2.20f});
        table.setWidthPercentage(100);
        table.setHeaderRows(1);
        table.setSplitLate(false);
        table.setSpacingAfter(16);

        addCompactHeaderCell(table, "ID", Element.ALIGN_LEFT);
        addCompactHeaderCell(table, "Filename", Element.ALIGN_LEFT);
        addCompactHeaderCell(table, "Format", Element.ALIGN_LEFT);
        addCompactHeaderCell(table, "Recorded At", Element.ALIGN_LEFT);
        addCompactHeaderCell(table, "Parse Status", Element.ALIGN_LEFT);
        addCompactHeaderCell(table, "Finding Count", Element.ALIGN_CENTER);
        addCompactHeaderCell(table, "Notes", Element.ALIGN_LEFT);

        for (UploadedReportSummary rep : reports) {
            addEvidenceBodyCell(table, "#" + rep.id(), EVIDENCE_BODY_FONT, Element.ALIGN_LEFT);
            addEvidenceBodyCell(table, safeText(rep.originalFilename()), EVIDENCE_BODY_FONT, Element.ALIGN_LEFT);
            addEvidenceBodyCell(table, "." + safeText(rep.fileExtension()) + " (" + formatSize(rep.fileSize()) + ")", EVIDENCE_BODY_FONT, Element.ALIGN_LEFT);
            addEvidenceBodyCell(table, formatTimestamp(rep.uploadedAt()), SMALL_MUTED_FONT, Element.ALIGN_LEFT);
            addEvidenceBodyCell(table, rep.parsingStatus().getDisplayName(), EVIDENCE_BODY_FONT, Element.ALIGN_LEFT);
            addEvidenceBodyCell(table, String.valueOf(rep.extractedFindingCount()), EVIDENCE_BODY_FONT, Element.ALIGN_CENTER);
            addEvidenceBodyCell(table, rep.parsingMessage() != null ? rep.parsingMessage() : "-", SMALL_MUTED_FONT, Element.ALIGN_LEFT);
        }

        document.add(table);
    }

    private void addFindingsSection(Document document, List<FindingSummaryItem> findings) throws DocumentException {
        addSectionHeading(document, "5. Vulnerability Findings");

        if (findings.isEmpty()) {
            Paragraph empty = new Paragraph("No vulnerability findings are currently recorded for this assessment.", BODY_FONT);
            empty.setSpacingAfter(14);
            document.add(empty);
            return;
        }

        for (FindingSummaryItem item : findings) {
            PdfPTable card = new PdfPTable(new float[]{1.3f, 3.3f});
            card.setWidthPercentage(100);
            card.setSplitLate(false);
            card.setSplitRows(true);
            card.setSpacingAfter(12);

            PdfPCell titleCell = new PdfPCell(new Phrase(
                    "#" + item.id() + " - " + safeText(item.title()),
                    TABLE_HEAD_FONT
            ));
            titleCell.setColspan(2);
            titleCell.setBackgroundColor(HEADER_BG);
            titleCell.setPadding(7);
            titleCell.setBorderColor(HEADER_BG);
            card.addCell(titleCell);

            addKeyValueRow(card, "Severity / Status",
                    item.severity().getDisplayName() + "  |  " + item.status().getDisplayName());
            addKeyValueRow(card, "Source",
                    item.sourceType().getDisplayName()
                            + (item.reportId() != null
                            ? " (Report #" + item.reportId() + ": " + safeText(item.reportFilename()) + ")"
                            : " (Analyst-entered observation)"));
            addKeyValueRow(card, "Category", item.category() != null ? item.category() : "Not specified");
            addKeyValueRow(card, "Affected Asset", item.affectedAsset() != null ? item.affectedAsset() : "Not specified");
            if (item.cveId() != null) {
                addKeyValueRow(card, "CVE Identifier", item.cveId());
            }
            addKeyValueRow(card, "Recorded At", formatTimestamp(item.createdAt()));
            addKeyValueRow(card, "Description", item.description());
            addKeyValueRowWithFont(card, "Evidence",
                    item.evidence() != null ? item.evidence() : "No supporting evidence recorded.", MONO_FONT);
            addKeyValueRow(card, "Remediation",
                    item.recommendation() != null ? item.recommendation() : "No remediation guidance recorded.");

            document.add(card);
        }
    }

    private void addConclusionSection(Document document, AssessmentSummaryResponse summary) throws DocumentException {
        addSectionHeading(document, "6. Conclusion and Limitations");

        FindingStatistics stats = summary.statistics();
        String conclusion = String.format(
                "Based on the currently recorded data in WebSec, assessment #%d includes %d finding(s): "
                        + "%d Critical, %d High, %d Medium, %d Low, and %d Informational. "
                        + "Current triage counts show %d Open, %d In Progress (Confirmed), %d Resolved, and %d False Positive.",
                summary.assessment().id(),
                stats.totalFindings(),
                stats.criticalCount(),
                stats.highCount(),
                stats.mediumCount(),
                stats.lowCount(),
                stats.informationalCount(),
                stats.openCount(),
                stats.inProgressCount(),
                stats.resolvedCount(),
                stats.falsePositiveCount()
        );

        Paragraph p1 = new Paragraph(conclusion, BODY_FONT);
        p1.setSpacingAfter(8);
        document.add(p1);

        Paragraph p2 = new Paragraph(
                "Important Limitations: " + safeText(summary.disclaimer()),
                SMALL_MUTED_FONT
        );
        p2.setSpacingAfter(6);
        document.add(p2);
    }

    private void addSectionHeading(Document document, String heading) throws DocumentException {
        Paragraph p = new Paragraph(heading, SECTION_FONT);
        p.setSpacingBefore(10);
        p.setSpacingAfter(6);
        document.add(p);
        document.add(new Chunk(""));
    }

    private void addHeaderCell(PdfPTable table, String text) {
        PdfPCell cell = new PdfPCell(new Phrase(safeText(text), TABLE_HEAD_FONT));
        cell.setBackgroundColor(HEADER_BG);
        cell.setBorderColor(HEADER_BG);
        cell.setPadding(6);
        table.addCell(cell);
    }

    private void addCompactHeaderCell(PdfPTable table, String text, int alignment) {
        PdfPCell cell = new PdfPCell(new Phrase(safeText(text), COMPACT_TABLE_HEAD_FONT));
        cell.setBackgroundColor(HEADER_BG);
        cell.setBorderColor(HEADER_BG);
        cell.setPadding(4.5f);
        cell.setHorizontalAlignment(alignment);
        cell.setVerticalAlignment(Element.ALIGN_MIDDLE);
        cell.setNoWrap(false);
        table.addCell(cell);
    }

    private void addEvidenceBodyCell(PdfPTable table, String value, Font font, int alignment) {
        Chunk chunk = new Chunk(safeText(value), font);
        chunk.setSplitCharacter(WRAP_SPLIT_CHARACTER);
        PdfPCell cell = new PdfPCell(new Phrase(chunk));
        cell.setBorderColor(BORDER_GRAY);
        cell.setPadding(4.5f);
        cell.setHorizontalAlignment(alignment);
        cell.setVerticalAlignment(Element.ALIGN_TOP);
        cell.setNoWrap(false);
        table.addCell(cell);
    }

    private void addKeyValueRow(PdfPTable table, String key, String value) {
        addKeyValueRowWithFont(table, key, value, BODY_FONT);
    }

    private void addKeyValueRowWithFont(PdfPTable table, String key, String value, Font valueFont) {
        PdfPCell keyCell = new PdfPCell(new Phrase(safeText(key), BODY_BOLD_FONT));
        keyCell.setBackgroundColor(SUBTLE_BG);
        keyCell.setBorderColor(BORDER_GRAY);
        keyCell.setPadding(6);
        table.addCell(keyCell);

        PdfPCell valCell = new PdfPCell(new Phrase(safeText(value), valueFont));
        valCell.setBorderColor(BORDER_GRAY);
        valCell.setPadding(6);
        table.addCell(valCell);
    }

    private void addBodyCell(PdfPTable table, String value, Font font) {
        PdfPCell cell = new PdfPCell(new Phrase(safeText(value), font));
        cell.setBorderColor(BORDER_GRAY);
        cell.setPadding(5);
        table.addCell(cell);
    }

    private String formatTimestamp(LocalDateTime value) {
        return value == null ? "-" : value.format(DISPLAY_DATE);
    }

    private String formatTimestampOrUnavailable(LocalDateTime value) {
        return value == null ? "Not available" : value.format(DISPLAY_DATE);
    }

    private String formatSize(Long bytes) {
        if (bytes == null || bytes < 0) return "0 B";
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        return String.format("%.2f MB", bytes / (1024.0 * 1024.0));
    }

    private String safeText(String raw) {
        if (raw == null || raw.isBlank()) {
            return "-";
        }
        // Normalize newlines/tabs and strip non-printable control characters for Type1 PDF fonts
        return raw.replace("\r\n", "\n")
                .replace('\r', '\n')
                .replace("\t", "  ")
                .replaceAll("[\\x00-\\x09\\x0B\\x0C\\x0E-\\x1F\\x7F]", " ")
                .trim();
    }

    private static class FooterPageEvent extends PdfPageEventHelper {
        private final Long assessmentId;

        FooterPageEvent(Long assessmentId) {
            this.assessmentId = assessmentId;
        }

        @Override
        public void onEndPage(PdfWriter writer, Document document) {
            int pageNumber = writer.getPageNumber();
            if (pageNumber <= 1) {
                return;
            }
            PdfContentByte cb = writer.getDirectContent();
            Rectangle pageSize = document.getPageSize();

            Phrase left = new Phrase(
                    "WebSec Academic Security Report  |  Assessment #" + assessmentId,
                    SMALL_MUTED_FONT
            );
            Phrase right = new Phrase("Page " + pageNumber, SMALL_MUTED_FONT);

            ColumnText.showTextAligned(
                    cb,
                    Element.ALIGN_LEFT,
                    left,
                    document.leftMargin(),
                    pageSize.getBottom(28),
                    0
            );
            ColumnText.showTextAligned(
                    cb,
                    Element.ALIGN_RIGHT,
                    right,
                    pageSize.getRight() - document.rightMargin(),
                    pageSize.getBottom(28),
                    0
            );
        }
    }
}
