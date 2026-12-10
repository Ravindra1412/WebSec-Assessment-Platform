package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.Finding;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import com.websec.platform.repository.TargetRepository;
import org.junit.jupiter.api.Test;
import org.openpdf.text.pdf.PdfReader;
import org.openpdf.text.pdf.parser.PdfTextExtractor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "app.reports.storage-dir=${java.io.tmpdir}/websec-test-reports-phase44"
})
@AutoConfigureMockMvc
class AssessmentReportControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TargetRepository targetRepository;

    @Autowired
    private AssessmentRepository assessmentRepository;

    @Autowired
    private ReportRepository reportRepository;

    @Autowired
    private FindingRepository findingRepository;

    @Value("${app.reports.storage-dir}")
    private String storageDir;

    private Long createTestTarget() throws Exception {
        String url = "http://localhost:3000/export-test-" + UUID.randomUUID();
        String body = """
                {
                  "targetName": "Export Test Target",
                  "targetUrl": "%s",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": true,
                  "authorizationNotes": "Phase 4.4 test target"
                }
                """.formatted(url);

        MvcResult result = mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    private Long createTestAssessment(Long targetId, String tool) throws Exception {
        String body = """
                {
                  "assessmentName": "Export Test Assessment",
                  "targetId": %d,
                  "assessmentTool": "%s",
                  "assessmentMode": "Report Import",
                  "description": "Consolidated export verification",
                  "authorizationConfirmed": true
                }
                """.formatted(targetId, tool);

        MvcResult result = mockMvc.perform(post("/api/assessments")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    private Long createManualFinding(
            Long assessmentId,
            String title,
            String severity,
            String status,
            String category,
            String description,
            String evidence,
            String recommendation
    ) throws Exception {
        String payload = """
                {
                  "assessmentId": %d,
                  "title": %s,
                  "severity": "%s",
                  "status": "%s",
                  "category": %s,
                  "affectedAsset": "http://localhost:3000/api/test",
                  "description": %s,
                  "evidence": %s,
                  "recommendation": %s
                }
                """.formatted(
                assessmentId,
                jsonString(title),
                severity,
                status,
                jsonString(category),
                jsonString(description),
                jsonString(evidence),
                jsonString(recommendation)
        );

        MvcResult result = mockMvc.perform(post("/api/findings")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    private String jsonString(String value) {
        if (value == null) return "null";
        String escaped = value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\r", "\\r")
                .replace("\n", "\\n")
                .replace("\t", "\\t");
        return "\"" + escaped + "\"";
    }

    @Test
    void summaryPdfAndCsvWorkForAssessmentWithReportsAndVariedFindings() throws Exception {
        Long targetId = createTestTarget();
        Long assessmentId = createTestAssessment(targetId, "Nmap");
        List<Long> reportIds = new ArrayList<>();
        List<Long> findingIds = new ArrayList<>();

        try {
            // Upload valid Nmap XML generating 1 Informational finding
            byte[] nmapXml = """
                    <?xml version="1.0"?>
                    <!DOCTYPE nmaprun>
                    <nmaprun scanner="nmap">
                      <host>
                        <address addr="127.0.0.1" addrtype="ipv4"/>
                        <ports>
                          <port protocol="tcp" portid="8080">
                            <state state="open" reason="syn-ack"/>
                            <service name="http"/>
                          </port>
                        </ports>
                      </host>
                    </nmaprun>
                    """.getBytes(StandardCharsets.UTF_8);

            MvcResult uploadRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", assessmentId)
                            .file(new MockMultipartFile("file", "nmap-export.xml", "application/xml", nmapXml)))
                    .andExpect(status().isCreated())
                    .andReturn();
            Long reportId = ((Number) JsonPath.read(uploadRes.getResponse().getContentAsString(), "$.id")).longValue();
            reportIds.add(reportId);

            // Collect imported finding ID for cleanup
            for (Finding f : findingRepository.findFiltered(assessmentId, null, null, null, null, null, null)) {
                findingIds.add(f.getId());
            }

            // Create manual findings covering all severities, statuses, long text, special chars, and CSV formula injection
            findingIds.add(createManualFinding(
                    assessmentId,
                    "=CMD|' /C calc'!A0, \"Quoted\" Title",
                    "Critical",
                    "Confirmed",
                    "Injection",
                    "Long description with special characters <script>alert(1)</script> & multiline\nline2. " + "D".repeat(3500),
                    "+SUM(1,2)\nLine2 \"with quotes\", and commas\tTabbed " + "E".repeat(3000),
                    "-2+3@HYPERLINK(\"http://evil.local\")"
            ));
            findingIds.add(createManualFinding(
                    assessmentId,
                    "High Finding Fixed",
                    "High",
                    "Fixed",
                    "Auth",
                    "Session issue fixed.",
                    "Header dump",
                    "Keep secure."
            ));
            findingIds.add(createManualFinding(
                    assessmentId,
                    "Medium Accepted Risk",
                    "Medium",
                    "Accepted Risk",
                    "Headers",
                    "Missing header accepted.",
                    "HTTP 200",
                    "Review annually."
            ));
            findingIds.add(createManualFinding(
                    assessmentId,
                    "Low False Positive",
                    "Low",
                    "False Positive",
                    "Banner",
                    "False positive note.",
                    "Server header",
                    "No action required."
            ));

            Assessment beforeSnapshot = assessmentRepository.findById(assessmentId).orElseThrow();
            long findingCountBefore = findingRepository.findFiltered(assessmentId, null, null, null, null, null, null).size();
            long reportCountBefore = reportRepository.findByAssessmentIdOrderByUploadedAtDescIdDesc(assessmentId).size();

            // 1. Summary API verification (severity + status counts + metadata)
            mockMvc.perform(get("/api/assessments/{id}/summary", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.generatedAt").isNotEmpty())
                    .andExpect(jsonPath("$.target.targetName").value("Export Test Target"))
                    .andExpect(jsonPath("$.target.authorizationConfirmed").value(true))
                    .andExpect(jsonPath("$.assessment.id").value(assessmentId))
                    .andExpect(jsonPath("$.assessment.status").value("Pending"))
                    .andExpect(jsonPath("$.uploadedReports.length()").value(1))
                    .andExpect(jsonPath("$.uploadedReports[0].originalFilename").value("nmap-export.xml"))
                    .andExpect(jsonPath("$.statistics.totalFindings").value(5))
                    .andExpect(jsonPath("$.statistics.criticalCount").value(1))
                    .andExpect(jsonPath("$.statistics.highCount").value(1))
                    .andExpect(jsonPath("$.statistics.mediumCount").value(1))
                    .andExpect(jsonPath("$.statistics.lowCount").value(1))
                    .andExpect(jsonPath("$.statistics.informationalCount").value(1))
                    .andExpect(jsonPath("$.statistics.openCount").value(1))
                    .andExpect(jsonPath("$.statistics.inProgressCount").value(1))
                    .andExpect(jsonPath("$.statistics.resolvedCount").value(2))
                    .andExpect(jsonPath("$.statistics.falsePositiveCount").value(1))
                    .andExpect(jsonPath("$.findings.length()").value(5));

            // 2. PDF export verification (valid PDF signature, headers, handles long text & special chars)
            MvcResult pdfRes = mockMvc.perform(get("/api/assessments/{id}/export/pdf", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(content().contentType(MediaType.APPLICATION_PDF))
                    .andExpect(header().string("Content-Disposition", containsString("attachment")))
                    .andExpect(header().string("Content-Disposition", containsString("websec-assessment-" + assessmentId + "-report.pdf")))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andReturn();

            byte[] pdfBytes = pdfRes.getResponse().getContentAsByteArray();
            assertThat(pdfBytes.length).isGreaterThan(500);
            assertThat(new String(pdfBytes, 0, 5, StandardCharsets.US_ASCII)).isEqualTo("%PDF-");
            String pdfText = extractPdfText(pdfBytes);
            assertThat(pdfText)
                    .contains("Created At")
                    .contains("Started At")
                    .contains("Not available")
                    .contains("Completed At")
                    .contains("Last Updated")
                    .contains("Finding Count");

            // 3. Findings CSV export verification (escaping + formula-injection neutralization)
            MvcResult csvRes = mockMvc.perform(get("/api/assessments/{id}/export/csv", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Disposition", containsString("websec-assessment-" + assessmentId + "-findings.csv")))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andReturn();

            String csvText = new String(csvRes.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8);
            assertThat(csvText).startsWith(
                    "Finding ID,Title,Severity,Status,Category,Description,Evidence,Remediation,Source Type,Report ID,Created At\r\n");
            // Neutralized formula prefixes with single quote and properly escaped quotes/commas/newlines
            assertThat(csvText).contains("\"'=CMD|' /C calc'!A0, \"\"Quoted\"\" Title\"");
            assertThat(csvText).contains("\"'+SUM(1,2)\nLine2 \"\"with quotes\"\", and commas\tTabbed");
            assertThat(csvText).contains("\"'-2+3@HYPERLINK(\"\"http://evil.local\"\")\"");

            // 3b. Summary CSV export verification for assessment with findings + artifact
            MvcResult summaryCsvRes = mockMvc.perform(get("/api/assessments/{id}/export/summary/csv", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Disposition", containsString("websec-assessment-" + assessmentId + "-summary.csv")))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andReturn();
            String summaryCsvText = new String(summaryCsvRes.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8);
            assertThat(summaryCsvText)
                    .contains("Section,Metric / Field,Value\r\n")
                    .contains("Assessment,Assessment ID," + assessmentId + "\r\n")
                    .contains("Assessment,Security Tool,Nmap\r\n")
                    .contains("Finding Statistics,Total Findings,5\r\n")
                    .contains("Finding Statistics,Critical,1\r\n")
                    .contains("Report ID,Filename,File Type,File Size (Bytes),Parsing Status,Extracted Finding Count\r\n")
                    .contains(reportId + ",nmap-export.xml,xml,");

            // 4. Verify generating summary, PDF, and CSV did NOT modify any DB records
            Assessment afterSnapshot = assessmentRepository.findById(assessmentId).orElseThrow();
            assertThat(afterSnapshot.getStatus()).isEqualTo(beforeSnapshot.getStatus());
            assertThat(afterSnapshot.getUpdatedAt()).isEqualTo(beforeSnapshot.getUpdatedAt());
            assertThat(findingRepository.findFiltered(assessmentId, null, null, null, null, null, null).size())
                    .isEqualTo(findingCountBefore);
            assertThat(reportRepository.findByAssessmentIdOrderByUploadedAtDescIdDesc(assessmentId).size())
                    .isEqualTo(reportCountBefore);
        } finally {
            for (Long fId : findingIds) {
                if (findingRepository.existsById(fId)) {
                    findingRepository.deleteById(fId);
                }
            }
            for (Long rId : reportIds) {
                reportRepository.findById(rId).ifPresent(r -> {
                    try {
                        Files.deleteIfExists(Paths.get(storageDir).toAbsolutePath().normalize().resolve(r.getStorageKey()));
                    } catch (Exception ignored) {
                    }
                    reportRepository.deleteById(rId);
                });
            }
            if (assessmentRepository.existsById(assessmentId)) {
                assessmentRepository.deleteById(assessmentId);
            }
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }

    @Test
    void emptyAssessmentAndInvalidAssessmentIdAreHandledGracefully() throws Exception {
        Long targetId = createTestTarget();
        Long emptyAssessmentId = createTestAssessment(targetId, "Burp Suite");

        try {
            // Empty assessment summary returns zero counts and empty arrays
            mockMvc.perform(get("/api/assessments/{id}/summary", emptyAssessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.uploadedReports.length()").value(0))
                    .andExpect(jsonPath("$.findings.length()").value(0))
                    .andExpect(jsonPath("$.statistics.totalFindings").value(0))
                    .andExpect(jsonPath("$.statistics.openCount").value(0));

            // Empty assessment PDF succeeds cleanly
            MvcResult emptyPdf = mockMvc.perform(get("/api/assessments/{id}/export/pdf", emptyAssessmentId))
                    .andExpect(status().isOk())
                    .andReturn();
            assertThat(new String(emptyPdf.getResponse().getContentAsByteArray(), 0, 5, StandardCharsets.US_ASCII))
                    .isEqualTo("%PDF-");

            // Empty assessment CSV returns valid header row only (findings) and full overview (summary CSV)
            MvcResult emptyCsv = mockMvc.perform(get("/api/assessments/{id}/export/csv", emptyAssessmentId))
                    .andExpect(status().isOk())
                    .andReturn();
            assertThat(new String(emptyCsv.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8))
                    .isEqualTo("Finding ID,Title,Severity,Status,Category,Description,Evidence,Remediation,Source Type,Report ID,Created At\r\n");

            MvcResult emptySummaryCsv = mockMvc.perform(get("/api/assessments/{id}/export/summary/csv", emptyAssessmentId))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Disposition", containsString("websec-assessment-" + emptyAssessmentId + "-summary.csv")))
                    .andReturn();
            assertThat(new String(emptySummaryCsv.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8))
                    .contains("Finding Statistics,Total Findings,0\r\n")
                    .contains("None,No evidence artifacts recorded,,0,Not Applicable,0\r\n");

            // Nonexistent assessment returns 404 on summary, pdf, findings csv, and summary csv
            mockMvc.perform(get("/api/assessments/{id}/summary", 987654321L))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.error").value("Assessment not found"));
            mockMvc.perform(get("/api/assessments/{id}/export/pdf", 987654321L))
                    .andExpect(status().isNotFound());
            mockMvc.perform(get("/api/assessments/{id}/export/csv", 987654321L))
                    .andExpect(status().isNotFound());
            mockMvc.perform(get("/api/assessments/{id}/export/summary/csv", 987654321L))
                    .andExpect(status().isNotFound());
        } finally {
            if (assessmentRepository.existsById(emptyAssessmentId)) {
                assessmentRepository.deleteById(emptyAssessmentId);
            }
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }

    @Test
    void summaryCsvHandlesZeroFindingsWithParsedSqlmapArtifactSpecialCharsAndExistingAssessment253ReadOnly() throws Exception {
        String specialUrl = "http://localhost:3000/sqlmap-csv-" + UUID.randomUUID();
        String targetBody = """
                {
                  "targetName": %s,
                  "targetUrl": "%s",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": true
                }
                """.formatted(jsonString("=SQLMAP, \"Lab\" Target\nLine2"), specialUrl);

        MvcResult targetRes = mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(targetBody))
                .andExpect(status().isCreated())
                .andReturn();
        Long targetId = ((Number) JsonPath.read(targetRes.getResponse().getContentAsString(), "$.id")).longValue();

        String assessmentBody = """
                {
                  "assessmentName": %s,
                  "targetId": %d,
                  "assessmentTool": "SQLmap",
                  "assessmentMode": "Direct Execution",
                  "authorizationConfirmed": true
                }
                """.formatted(jsonString("+JuiceShop, \"SQLi\" Check\nRun1"), targetId);
        MvcResult assessRes = mockMvc.perform(post("/api/assessments")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(assessmentBody))
                .andExpect(status().isCreated())
                .andReturn();
        Long assessmentId = ((Number) JsonPath.read(assessRes.getResponse().getContentAsString(), "$.id")).longValue();
        Long reportId = null;

        try {
            // Upload clean SQLmap JSON producing 0 findings + Parsed status
            byte[] cleanSqlmapJson = """
                    {
                      "success": true,
                      "data": [],
                      "error": [],
                      "meta": { "api_version": 1, "sqlmap_version": "1.10.12.28#dev", "url": "http://localhost:3000" }
                    }
                    """.getBytes(StandardCharsets.UTF_8);

            MvcResult uploadRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", assessmentId)
                            .file(new MockMultipartFile("file", "sqlmap-clean.json", "application/json", cleanSqlmapJson)))
                    .andExpect(status().isCreated())
                    .andReturn();
            reportId = ((Number) JsonPath.read(uploadRes.getResponse().getContentAsString(), "$.id")).longValue();

            MvcResult summaryCsv = mockMvc.perform(get("/api/assessments/{id}/export/summary/csv", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Disposition", containsString("websec-assessment-" + assessmentId + "-summary.csv")))
                    .andReturn();
            String csvText = new String(summaryCsv.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8);

            assertThat(csvText)
                    .contains("Assessment,Assessment Name,\"'+JuiceShop, \"\"SQLi\"\" Check\nRun1\"\r\n")
                    .contains("Target,Target Name,\"'=SQLMAP, \"\"Lab\"\" Target\nLine2\"\r\n")
                    .contains("Assessment,Security Tool,SQLmap\r\n")
                    .contains("Finding Statistics,Total Findings,0\r\n")
                    .contains(reportId + ",sqlmap-clean.json,json,")
                    .contains(",Parsed,0\r\n");

            // Read-only verification against real Assessment #253 in websec_db when present (zero DB modifications)
            if (assessmentRepository.existsById(253L)) {
                MvcResult real253SummaryCsv = mockMvc.perform(get("/api/assessments/253/export/summary/csv"))
                        .andExpect(status().isOk())
                        .andExpect(header().string("Content-Disposition", containsString("assessment-253-summary.csv")))
                        .andReturn();
                String real253Text = new String(real253SummaryCsv.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8);
                assertThat(real253Text)
                        .contains("Assessment,Assessment ID,253\r\n")
                        .contains("Assessment,Security Tool,SQLmap\r\n")
                        .contains("Finding Statistics,Total Findings,0\r\n")
                        .contains("sqlmap-execution-49.json,json,")
                        .contains(",Parsed,0\r\n");

                MvcResult real253FindingsCsv = mockMvc.perform(get("/api/assessments/253/export/csv"))
                        .andExpect(status().isOk())
                        .andExpect(header().string("Content-Disposition", containsString("assessment-253-findings.csv")))
                        .andReturn();
                assertThat(new String(real253FindingsCsv.getResponse().getContentAsByteArray(), StandardCharsets.UTF_8))
                        .isEqualTo("Finding ID,Title,Severity,Status,Category,Description,Evidence,Remediation,Source Type,Report ID,Created At\r\n");

                MvcResult real253SummaryJson = mockMvc.perform(get("/api/assessments/253/summary"))
                        .andExpect(status().isOk())
                        .andReturn();
                String summary253Body = real253SummaryJson.getResponse().getContentAsString();
                List<String> artifactFilenames = JsonPath.read(summary253Body, "$.uploadedReports[*].originalFilename");

                MvcResult real253Pdf = mockMvc.perform(get("/api/assessments/253/export/pdf"))
                        .andExpect(status().isOk())
                        .andReturn();
                byte[] real253PdfBytes = real253Pdf.getResponse().getContentAsByteArray();
                assertThat(new String(real253PdfBytes, 0, 5, StandardCharsets.US_ASCII))
                        .isEqualTo("%PDF-");

                String real253PdfText = extractPdfText(real253PdfBytes);
                assertThat(real253PdfText)
                        .contains("3. Assessment and Target Details")
                        .contains("Created At")
                        .contains("Started At")
                        .contains("Completed At")
                        .contains("Last Updated")
                        .contains("4. Report and Evidence Artifacts")
                        .contains("Finding Count")
                        .contains("No vulnerability findings are currently recorded for this assessment.")
                        .doesNotContain("Findings\nNotes");
                for (String artifactName : artifactFilenames) {
                    assertThat(real253PdfText.replace("\n", "").replace(" ", ""))
                            .contains(artifactName.replace(" ", ""));
                }
            }
        } finally {
            if (reportId != null) {
                Long idToDelete = reportId;
                reportRepository.findById(idToDelete).ifPresent(r -> {
                    try {
                        Files.deleteIfExists(Paths.get(storageDir).toAbsolutePath().normalize().resolve(r.getStorageKey()));
                    } catch (Exception ignored) {
                    }
                    reportRepository.deleteById(idToDelete);
                });
            }
            if (assessmentRepository.existsById(assessmentId)) {
                assessmentRepository.deleteById(assessmentId);
            }
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }

    private String extractPdfText(byte[] pdfBytes) throws Exception {
        StringBuilder sb = new StringBuilder();
        try (PdfReader reader = new PdfReader(pdfBytes)) {
            PdfTextExtractor extractor = new PdfTextExtractor(reader);
            for (int page = 1; page <= reader.getNumberOfPages(); page++) {
                sb.append(extractor.getTextFromPage(page)).append("\n");
            }
        }
        return sb.toString();
    }
}
