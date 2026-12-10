package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.entity.Report;
import com.websec.platform.parser.ReportParserService;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import com.websec.platform.repository.TargetRepository;
import org.junit.jupiter.api.Test;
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
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "app.reports.storage-dir=${java.io.tmpdir}/websec-test-reports-findings"
})
@AutoConfigureMockMvc
class FindingControllerTest {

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

    @Autowired
    private ReportParserService reportParserService;

    @Value("${app.reports.storage-dir}")
    private String storageDir;

    private Long createTestTarget() throws Exception {
        String url = "http://localhost:3000/finding-test-" + UUID.randomUUID();
        String body = """
                {
                  "targetName": "Finding Test Target",
                  "targetUrl": "%s",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": true,
                  "authorizationNotes": "Phase 4.3 test target"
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
                  "assessmentName": "Finding Test %s",
                  "targetId": %d,
                  "assessmentTool": "%s",
                  "assessmentMode": "Report Import",
                  "description": "Phase 4.3 finding test",
                  "authorizationConfirmed": true
                }
                """.formatted(tool, targetId, tool);

        MvcResult result = mockMvc.perform(post("/api/assessments")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    @Test
    void uploadParsesFindingsPreventsDuplicatesAndBlocksReportDeletionUntilFindingsRemoved() throws Exception {
        Long targetId = createTestTarget();
        Long assessmentId = createTestAssessment(targetId, "Burp Suite");
        List<Long> reportIds = new ArrayList<>();
        List<Long> findingIds = new ArrayList<>();

        try {
            byte[] burpXml = """
                    <?xml version="1.0"?>
                    <issues>
                      <issue>
                        <serialNumber>5001</serialNumber>
                        <name>SQL Injection in Login</name>
                        <host>http://localhost:3000</host>
                        <path>/rest/user/login</path>
                        <severity>Critical</severity>
                        <issueDetail>Unsanitized SQL query detected.</issueDetail>
                        <remediationDetail>Use parameterized queries.</remediationDetail>
                      </issue>
                    </issues>
                    """.getBytes(StandardCharsets.UTF_8);

            MockMultipartFile burpFile = new MockMultipartFile("file", "burp-issues.xml", "application/xml", burpXml);

            MvcResult uploadRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", assessmentId).file(burpFile))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.parsingStatus").value("Parsed"))
                    .andExpect(jsonPath("$.extractedFindingCount").value(1))
                    .andExpect(jsonPath("$.parsedAt").isNotEmpty())
                    .andReturn();

            Long reportId = ((Number) JsonPath.read(uploadRes.getResponse().getContentAsString(), "$.id")).longValue();
            reportIds.add(reportId);

            // Assessment status must remain Pending
            mockMvc.perform(get("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Pending"));

            // Retrieve imported finding via report and assessment endpoints
            MvcResult reportFindingsRes = mockMvc.perform(get("/api/reports/{reportId}/findings", reportId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1))
                    .andExpect(jsonPath("$[0].title").value("SQL Injection in Login"))
                    .andExpect(jsonPath("$[0].severity").value("Critical"))
                    .andExpect(jsonPath("$[0].sourceType").value("Imported"))
                    .andExpect(jsonPath("$[0].status").value("Open"))
                    .andReturn();

            Long findingId = ((Number) JsonPath.read(reportFindingsRes.getResponse().getContentAsString(), "$[0].id")).longValue();
            findingIds.add(findingId);

            // Re-running parser on the same report must NOT create duplicate findings
            Report persistedReport = reportRepository.findById(reportId).orElseThrow();
            Path storedPath = Paths.get(storageDir).toAbsolutePath().normalize().resolve(persistedReport.getStorageKey());
            Report reprocessed = reportParserService.parseAndPersistFindings(persistedReport, storedPath);
            assertThat(reprocessed.getExtractedFindingCount()).isZero();

            mockMvc.perform(get("/api/reports/{reportId}/findings", reportId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1));

            // Report deletion must be blocked (409 Conflict) while finding references it
            mockMvc.perform(delete("/api/reports/{reportId}", reportId))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error").value("Report has linked findings"));

            // Delete finding, then deleting report succeeds
            mockMvc.perform(delete("/api/findings/{id}", findingId))
                    .andExpect(status().isNoContent());
            findingIds.remove(findingId);

            mockMvc.perform(delete("/api/reports/{reportId}", reportId))
                    .andExpect(status().isNoContent());
            reportIds.remove(reportId);
        } finally {
            cleanupCreatedRecords(findingIds, reportIds, List.of(assessmentId), List.of(targetId));
        }
    }

    @Test
    void wiresharkUploadPreservesEvidenceAndSupportsManualFindingsCrudAndFiltering() throws Exception {
        Long targetId = createTestTarget();
        Long wiresharkAssessmentId = createTestAssessment(targetId, "Wireshark");
        Long otherAssessmentId = createTestAssessment(targetId, "Nmap");
        List<Long> reportIds = new ArrayList<>();
        List<Long> findingIds = new ArrayList<>();

        try {
            // 1. Upload Wireshark PCAP -> must NOT extract vulnerability findings
            byte[] pcapBytes = new byte[24];
            pcapBytes[0] = (byte) 0xD4;
            pcapBytes[1] = (byte) 0xC3;
            pcapBytes[2] = (byte) 0xB2;
            pcapBytes[3] = (byte) 0xA1;
            MockMultipartFile pcapFile = new MockMultipartFile("file", "capture.pcap", "application/octet-stream", pcapBytes);

            MvcResult pcapRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", wiresharkAssessmentId).file(pcapFile))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.parsingStatus").value("Not Applicable"))
                    .andExpect(jsonPath("$.extractedFindingCount").value(0))
                    .andReturn();
            Long pcapReportId = ((Number) JsonPath.read(pcapRes.getResponse().getContentAsString(), "$.id")).longValue();
            reportIds.add(pcapReportId);

            mockMvc.perform(get("/api/reports/{reportId}/findings", pcapReportId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(0));

            // 2. Create manual finding linked to Wireshark assessment & PCAP capture
            String manualBody = """
                    {
                      "assessmentId": %d,
                      "reportId": %d,
                      "title": "Cleartext Session Token Observed in Capture",
                      "severity": "High",
                      "description": "Unencrypted HTTP session cookie observed in packet capture.",
                      "category": "Sensitive Data Exposure",
                      "affectedAsset": "http://localhost:3000/login",
                      "evidence": "Frame 42: Cookie: session=abc123",
                      "recommendation": "Enforce HTTPS with Secure and HttpOnly cookie flags."
                    }
                    """.formatted(wiresharkAssessmentId, pcapReportId);

            MvcResult manualRes = mockMvc.perform(post("/api/findings")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(manualBody))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.sourceType").value("Manual"))
                    .andExpect(jsonPath("$.status").value("Open"))
                    .andExpect(jsonPath("$.severity").value("High"))
                    .andExpect(jsonPath("$.reportId").value(pcapReportId))
                    .andReturn();
            Long manualId = ((Number) JsonPath.read(manualRes.getResponse().getContentAsString(), "$.id")).longValue();
            findingIds.add(manualId);

            // 3. Filtering by severity, status, assessmentId, and search
            mockMvc.perform(get("/api/findings")
                            .param("assessmentId", wiresharkAssessmentId.toString())
                            .param("severity", "High")
                            .param("status", "Open")
                            .param("search", "Cleartext"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$[*].id", hasItem(manualId.intValue())));

            // 4. Update permitted fields via PUT /api/findings/{id}
            String updateBody = """
                    {
                      "title": "Cleartext Auth Cookie Observed",
                      "severity": "Medium",
                      "description": "Updated description after review.",
                      "category": "Transport Security",
                      "affectedAsset": "http://localhost:3000/login",
                      "evidence": "Frame 42",
                      "recommendation": "Enable TLS.",
                      "cveId": "",
                      "status": "Confirmed"
                    }
                    """;
            mockMvc.perform(put("/api/findings/{id}", manualId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(updateBody))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.title").value("Cleartext Auth Cookie Observed"))
                    .andExpect(jsonPath("$.severity").value("Medium"))
                    .andExpect(jsonPath("$.status").value("Confirmed"))
                    .andExpect(jsonPath("$.assessmentId").value(wiresharkAssessmentId))
                    .andExpect(jsonPath("$.sourceType").value("Manual"));

            // 5. Update status via PATCH /api/findings/{id}/status
            mockMvc.perform(patch("/api/findings/{id}/status", manualId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"status\":\"Fixed\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Fixed"));

            // 6. Validation errors: nonexistent assessment -> 404, mismatched report -> 400
            mockMvc.perform(post("/api/findings")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "assessmentId": 987654321,
                                      "title": "Invalid Assessment",
                                      "severity": "Low",
                                      "description": "Should fail"
                                    }
                                    """))
                    .andExpect(status().isNotFound());

            mockMvc.perform(post("/api/findings")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {
                                      "assessmentId": %d,
                                      "reportId": %d,
                                      "title": "Mismatched Report",
                                      "severity": "Low",
                                      "description": "Report belongs to a different assessment"
                                    }
                                    """.formatted(otherAssessmentId, pcapReportId)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("Invalid finding reference"));

            // 7. Unsupported XML structure for Nmap preserves uploaded report with Failed parsing status
            MockMultipartFile unsupportedNmap = new MockMultipartFile(
                    "file", "unsupported.xml", "application/xml", "<notnmap/>".getBytes(StandardCharsets.UTF_8));
            MvcResult failedParseRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", otherAssessmentId).file(unsupportedNmap))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.parsingStatus").value("Failed"))
                    .andExpect(jsonPath("$.extractedFindingCount").value(0))
                    .andReturn();
            Long failedReportId = ((Number) JsonPath.read(failedParseRes.getResponse().getContentAsString(), "$.id")).longValue();
            reportIds.add(failedReportId);
        } finally {
            cleanupCreatedRecords(findingIds, reportIds, List.of(wiresharkAssessmentId, otherAssessmentId), List.of(targetId));
        }
    }

    private void cleanupCreatedRecords(
            List<Long> findingIds,
            List<Long> reportIds,
            List<Long> assessmentIds,
            List<Long> targetIds
    ) {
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
        for (Long aId : assessmentIds) {
            if (assessmentRepository.existsById(aId)) {
                assessmentRepository.deleteById(aId);
            }
        }
        for (Long tId : targetIds) {
            if (targetRepository.existsById(tId)) {
                targetRepository.deleteById(tId);
            }
        }
    }
}
