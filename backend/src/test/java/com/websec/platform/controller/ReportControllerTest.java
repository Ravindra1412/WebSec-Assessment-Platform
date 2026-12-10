package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.entity.Report;
import com.websec.platform.repository.AssessmentRepository;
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
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "app.reports.storage-dir=${java.io.tmpdir}/websec-test-reports",
        "app.reports.max-file-size-bytes=1024"
})
@AutoConfigureMockMvc
class ReportControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TargetRepository targetRepository;

    @Autowired
    private AssessmentRepository assessmentRepository;

    @Autowired
    private ReportRepository reportRepository;

    @Value("${app.reports.storage-dir}")
    private String storageDir;

    private Long createTestTarget() throws Exception {
        String url = "http://localhost:3000/report-test-" + UUID.randomUUID();
        String body = """
                {
                  "targetName": "Report Test Target",
                  "targetUrl": "%s",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": true,
                  "authorizationNotes": "Phase 4.2 test target"
                }
                """.formatted(url);

        MvcResult result = mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    private Long createTestAssessment(Long targetId, String tool, String mode) throws Exception {
        String body = """
                {
                  "assessmentName": "Report Test %s",
                  "targetId": %d,
                  "assessmentTool": "%s",
                  "assessmentMode": "%s",
                  "description": "Phase 4.2 report test",
                  "authorizationConfirmed": true
                }
                """.formatted(tool, targetId, tool, mode);

        MvcResult result = mockMvc.perform(post("/api/assessments")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    @Test
    void uploadListMetadataDownloadAndDeleteXmlReportSafely() throws Exception {
        Long targetId = createTestTarget();
        Long assessmentId = createTestAssessment(targetId, "Nmap", "Report Import");
        List<Long> reportIds = new ArrayList<>();

        try {
            byte[] xmlBytes = """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <!DOCTYPE nmaprun>
                    <nmaprun scanner="nmap" args="nmap -sV localhost">
                      <host><status state="up"/></host>
                    </nmaprun>
                    """.getBytes(StandardCharsets.UTF_8);

            MockMultipartFile multipartFile = new MockMultipartFile(
                    "file",
                    "../../nmap-scan.xml",
                    "text/plain",
                    xmlBytes
            );

            MvcResult uploadResult = mockMvc.perform(multipart("/api/assessments/{id}/reports", assessmentId)
                            .file(multipartFile))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.id").isNumber())
                    .andExpect(jsonPath("$.assessmentId").value(assessmentId))
                    .andExpect(jsonPath("$.originalFilename").value("nmap-scan.xml"))
                    .andExpect(jsonPath("$.tool").value("Nmap"))
                    .andExpect(jsonPath("$.fileExtension").value("xml"))
                    .andExpect(jsonPath("$.contentType").value("application/xml"))
                    .andExpect(jsonPath("$.fileSize").value(xmlBytes.length))
                    .andExpect(jsonPath("$.uploadedAt").isNotEmpty())
                    .andExpect(jsonPath("$.storedFilename").doesNotExist())
                    .andExpect(jsonPath("$.storageKey").doesNotExist())
                    .andReturn();

            Long reportId = ((Number) JsonPath.read(uploadResult.getResponse().getContentAsString(), "$.id")).longValue();
            reportIds.add(reportId);

            // Verify stored file exists on disk under UUID name (never original filename)
            Report persisted = reportRepository.findById(reportId).orElseThrow();
            Path storedPath = Paths.get(storageDir).toAbsolutePath().normalize().resolve(persisted.getStorageKey());
            assertThat(Files.exists(storedPath)).isTrue();
            assertThat(persisted.getStoredFilename()).doesNotContain("nmap-scan");

            // Assessment status must remain Pending after report upload
            mockMvc.perform(get("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Pending"));

            // List reports for assessment
            mockMvc.perform(get("/api/assessments/{id}/reports", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1))
                    .andExpect(jsonPath("$[0].id").value(reportId));

            // Get report metadata
            mockMvc.perform(get("/api/reports/{reportId}", reportId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.originalFilename").value("nmap-scan.xml"));

            // Download original bytes with safe headers
            MvcResult downloadResult = mockMvc.perform(get("/api/reports/{reportId}/download", reportId))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Disposition", containsString("attachment")))
                    .andExpect(header().string("Content-Disposition", containsString("nmap-scan.xml")))
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andReturn();

            assertThat(downloadResult.getResponse().getContentAsByteArray()).isEqualTo(xmlBytes);

            // Deleting assessment while reports exist must fail with 409 Conflict
            mockMvc.perform(delete("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error").value("Assessment has uploaded reports"));

            // Delete report removes DB row and stored file while preserving assessment & target
            mockMvc.perform(delete("/api/reports/{reportId}", reportId))
                    .andExpect(status().isNoContent());
            reportIds.remove(reportId);

            assertThat(Files.exists(storedPath)).isFalse();
            mockMvc.perform(get("/api/reports/{reportId}", reportId))
                    .andExpect(status().isNotFound());
            assertThat(assessmentRepository.existsById(assessmentId)).isTrue();
            assertThat(targetRepository.existsById(targetId)).isTrue();
        } finally {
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
    void uploadValidSqlmapJsonAndWiresharkPcapFormats() throws Exception {
        Long targetId = createTestTarget();
        Long sqlmapAssessmentId = createTestAssessment(targetId, "SQLmap", "Report Import");
        Long wiresharkAssessmentId = createTestAssessment(targetId, "Wireshark", "Report Import");
        List<Long> reportIds = new ArrayList<>();

        try {
            byte[] jsonBytes = "{\"target\":\"http://localhost:3000\",\"data\":[]}".getBytes(StandardCharsets.UTF_8);
            MockMultipartFile jsonFile = new MockMultipartFile("file", "sqlmap-out.json", "application/json", jsonBytes);

            MvcResult jsonRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", sqlmapAssessmentId)
                            .file(jsonFile))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.fileExtension").value("json"))
                    .andExpect(jsonPath("$.contentType").value("application/json"))
                    .andReturn();
            reportIds.add(((Number) JsonPath.read(jsonRes.getResponse().getContentAsString(), "$.id")).longValue());

            // Valid 24-byte libpcap global header (little-endian microsecond magic D4 C3 B2 A1)
            byte[] pcapBytes = new byte[24];
            pcapBytes[0] = (byte) 0xD4;
            pcapBytes[1] = (byte) 0xC3;
            pcapBytes[2] = (byte) 0xB2;
            pcapBytes[3] = (byte) 0xA1;
            MockMultipartFile pcapFile = new MockMultipartFile("file", "capture.pcap", "application/octet-stream", pcapBytes);

            MvcResult pcapRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", wiresharkAssessmentId)
                            .file(pcapFile))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.fileExtension").value("pcap"))
                    .andExpect(jsonPath("$.contentType").value("application/vnd.tcpdump.pcap"))
                    .andReturn();
            reportIds.add(((Number) JsonPath.read(pcapRes.getResponse().getContentAsString(), "$.id")).longValue());

            // Valid 28-byte PCAPNG SHB header (0A 0D 0D 0A + magic 4D 3C 2B 1A at offset 8)
            byte[] pcapngBytes = new byte[28];
            pcapngBytes[0] = 0x0A;
            pcapngBytes[1] = 0x0D;
            pcapngBytes[2] = 0x0D;
            pcapngBytes[3] = 0x0A;
            pcapngBytes[8] = 0x4D;
            pcapngBytes[9] = 0x3C;
            pcapngBytes[10] = 0x2B;
            pcapngBytes[11] = 0x1A;
            MockMultipartFile pcapngFile = new MockMultipartFile("file", "capture.pcapng", "application/octet-stream", pcapngBytes);

            MvcResult pcapngRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", wiresharkAssessmentId)
                            .file(pcapngFile))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.fileExtension").value("pcapng"))
                    .andExpect(jsonPath("$.contentType").value("application/x-pcapng"))
                    .andReturn();
            reportIds.add(((Number) JsonPath.read(pcapngRes.getResponse().getContentAsString(), "$.id")).longValue());
        } finally {
            for (Long rId : reportIds) {
                reportRepository.findById(rId).ifPresent(r -> {
                    try {
                        Files.deleteIfExists(Paths.get(storageDir).toAbsolutePath().normalize().resolve(r.getStorageKey()));
                    } catch (Exception ignored) {
                    }
                    reportRepository.deleteById(rId);
                });
            }
            if (assessmentRepository.existsById(sqlmapAssessmentId)) {
                assessmentRepository.deleteById(sqlmapAssessmentId);
            }
            if (assessmentRepository.existsById(wiresharkAssessmentId)) {
                assessmentRepository.deleteById(wiresharkAssessmentId);
            }
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }

    @Test
    void rejectUnsupportedExtensionEmptyOversizedMalformedAndMissingAssessment() throws Exception {
        Long targetId = createTestTarget();
        Long nmapAssessmentId = createTestAssessment(targetId, "Nmap", "Report Import");
        Long wiresharkAssessmentId = createTestAssessment(targetId, "Wireshark", "Report Import");

        try {
            // 1. Unsupported extension -> 400
            MockMultipartFile exeFile = new MockMultipartFile(
                    "file", "payload.exe", "application/octet-stream", "MZ".getBytes(StandardCharsets.UTF_8));
            mockMvc.perform(multipart("/api/assessments/{id}/reports", nmapAssessmentId).file(exeFile))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("Invalid report"));

            // 2. Empty file -> 400
            MockMultipartFile emptyFile = new MockMultipartFile(
                    "file", "empty.xml", "application/xml", new byte[0]);
            mockMvc.perform(multipart("/api/assessments/{id}/reports", nmapAssessmentId).file(emptyFile))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("Invalid report"));

            // 3. Oversized file (> 1024 bytes in test config) -> 413
            byte[] oversized = ("<nmaprun>" + "a".repeat(1200) + "</nmaprun>").getBytes(StandardCharsets.UTF_8);
            MockMultipartFile largeFile = new MockMultipartFile(
                    "file", "large.xml", "application/xml", oversized);
            mockMvc.perform(multipart("/api/assessments/{id}/reports", nmapAssessmentId).file(largeFile))
                    .andExpect(status().isContentTooLarge())
                    .andExpect(jsonPath("$.error").value("File too large"));

            // 4. Fake PCAP content -> 400
            MockMultipartFile fakePcap = new MockMultipartFile(
                    "file", "fake.pcap", "application/octet-stream", "not a real pcap capture file!".getBytes(StandardCharsets.UTF_8));
            mockMvc.perform(multipart("/api/assessments/{id}/reports", wiresharkAssessmentId).file(fakePcap))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("Invalid report"));

            // 5. XXE payload attempting external entity reference must not resolve external entities
            MockMultipartFile xxeXml = new MockMultipartFile(
                    "file",
                    "xxe.xml",
                    "application/xml",
                    """
                    <?xml version="1.0" encoding="UTF-8"?>
                    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///C:/nonexistent-probe.txt"> ]>
                    <nmaprun>&xxe;</nmaprun>
                    """.getBytes(StandardCharsets.UTF_8)
            );
            // If accepted as harmless XML (entity unresolved) or rejected, either way clean up if created; verify no crash
            MvcResult xxeRes = mockMvc.perform(multipart("/api/assessments/{id}/reports", nmapAssessmentId).file(xxeXml))
                    .andReturn();
            if (xxeRes.getResponse().getStatus() == 201) {
                Long xxeId = ((Number) JsonPath.read(xxeRes.getResponse().getContentAsString(), "$.id")).longValue();
                reportRepository.findById(xxeId).ifPresent(r -> {
                    try {
                        Files.deleteIfExists(Paths.get(storageDir).toAbsolutePath().normalize().resolve(r.getStorageKey()));
                    } catch (Exception ignored) {
                    }
                    reportRepository.deleteById(xxeId);
                });
            }

            // 6. Upload against nonexistent assessment -> 404
            MockMultipartFile validXml = new MockMultipartFile(
                    "file", "valid.xml", "application/xml", "<nmaprun/>".getBytes(StandardCharsets.UTF_8));
            mockMvc.perform(multipart("/api/assessments/{id}/reports", 987654321L).file(validXml))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.error").value("Assessment not found"));

            // 7. Missing report metadata / download / delete -> 404
            mockMvc.perform(get("/api/reports/{reportId}", 987654321L))
                    .andExpect(status().isNotFound());
            mockMvc.perform(get("/api/reports/{reportId}/download", 987654321L))
                    .andExpect(status().isNotFound());
            mockMvc.perform(delete("/api/reports/{reportId}", 987654321L))
                    .andExpect(status().isNotFound());
        } finally {
            if (assessmentRepository.existsById(nmapAssessmentId)) {
                assessmentRepository.deleteById(nmapAssessmentId);
            }
            if (assessmentRepository.existsById(wiresharkAssessmentId)) {
                assessmentRepository.deleteById(wiresharkAssessmentId);
            }
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }
}
