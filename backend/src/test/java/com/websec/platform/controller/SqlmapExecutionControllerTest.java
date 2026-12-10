package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.dto.SqlmapStatusResponse;
import com.websec.platform.entity.AssessmentExecution;
import com.websec.platform.entity.Target;
import com.websec.platform.repository.AssessmentExecutionRepository;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import com.websec.platform.repository.TargetRepository;
import com.websec.platform.service.SqlmapProcessRunner;
import com.websec.platform.service.SystemSqlmapProcessRunner;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "app.reports.storage-dir=${java.io.tmpdir}/websec-test-sqlmap-reports",
        "app.tools.sqlmap.timeout-seconds=5"
})
@AutoConfigureMockMvc
class SqlmapExecutionControllerTest {

    private static final String VALID_SQLMAP_REPORT_JSON = """
            {
              "success": true,
              "data": [
                {
                  "status": 1,
                  "type": 0,
                  "type_name": "TARGET",
                  "value": { "url": "http://127.0.0.1:8080/items?id=1&token=secret123" }
                },
                {
                  "status": 1,
                  "type": 2,
                  "type_name": "DBMS_FINGERPRINT",
                  "value": "MySQL 8.0"
                },
                {
                  "status": 1,
                  "type": 1,
                  "type_name": "TECHNIQUES",
                  "value": [
                    {
                      "place": "GET",
                      "parameter": "id",
                      "dbms": "MySQL",
                      "data": [
                        {
                          "technique": "boolean-based blind",
                          "title": "AND boolean-based blind - WHERE or HAVING clause",
                          "payload": "id=1 AND 4321=4321"
                        }
                      ]
                    }
                  ]
                }
              ],
              "error": [],
              "meta": {
                "api_version": 1,
                "sqlmap_version": "1.10.12.28#dev",
                "url": "http://127.0.0.1:8080/items?id=1&token=secret123"
              }
            }
            """;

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
    private AssessmentExecutionRepository executionRepository;

    @Value("${app.tools.sqlmap.script-path}")
    private String configuredScriptPath;

    @MockitoBean
    private SqlmapProcessRunner processRunner;

    private Long createTarget(String url, String environmentType) throws Exception {
        String body = """
                {
                  "targetName": "SQLmap Test Target",
                  "targetUrl": "%s",
                  "environmentType": "%s",
                  "authorizationConfirmed": true,
                  "authorizationNotes": "SQLmap test authorization"
                }
                """.formatted(url, environmentType);

        MvcResult result = mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    private Long createAssessment(Long targetId, String tool, String mode) throws Exception {
        String body = """
                {
                  "assessmentName": "SQLmap Execution Test %s",
                  "targetId": %d,
                  "assessmentTool": "%s",
                  "assessmentMode": "%s",
                  "description": "Controlled SQLmap test assessment",
                  "authorizationConfirmed": true
                }
                """.formatted(UUID.randomUUID(), targetId, tool, mode);

        MvcResult result = mockMvc.perform(post("/api/assessments")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        return ((Number) JsonPath.read(result.getResponse().getContentAsString(), "$.id")).longValue();
    }

    private Long insertTargetBypassingUrlValidation(String url, String environmentType) {
        Target target = new Target();
        target.setTargetName("Blocked SQLmap Target " + UUID.randomUUID());
        target.setTargetUrl(url);
        target.setEnvironmentType(com.websec.platform.entity.EnvironmentType.fromValue(environmentType));
        target.setAuthorizationConfirmed(true);
        return targetRepository.save(target).getId();
    }

    private void cleanupRecords(List<Long> assessmentIds, List<Long> targetIds) {
        for (Long assessmentId : assessmentIds) {
            List<AssessmentExecution> executions = executionRepository.findByAssessmentIdOrderByCreatedAtDescIdDesc(assessmentId);
            if (!executions.isEmpty()) {
                executionRepository.deleteAllById(executions.stream().map(AssessmentExecution::getId).toList());
            }
            findingRepository.findFiltered(assessmentId, null, null, null, null, null, null)
                    .forEach(f -> findingRepository.deleteById(f.getId()));
            reportRepository.findByAssessmentIdOrderByUploadedAtDescIdDesc(assessmentId)
                    .forEach(r -> reportRepository.deleteById(r.getId()));
            if (assessmentRepository.existsById(assessmentId)) {
                assessmentRepository.deleteById(assessmentId);
            }
        }
        for (Long targetId : targetIds) {
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }

    private String pollUntilTerminalStatus(Long executionId) throws Exception {
        long deadline = System.currentTimeMillis() + 4500L;
        while (System.currentTimeMillis() < deadline) {
            MvcResult res = mockMvc.perform(get("/api/sqlmap-executions/{executionId}", executionId))
                    .andExpect(status().isOk())
                    .andReturn();
            String json = res.getResponse().getContentAsString();
            String statusValue = JsonPath.read(json, "$.status");
            if (!"Pending".equals(statusValue) && !"Running".equals(statusValue)) {
                return json;
            }
            Thread.sleep(25L);
        }
        throw new AssertionError("Timed out waiting for SQLmap execution " + executionId + " to finish.");
    }

    @Test
    void statusEndpointAndWslPathConversionWorkSafely() throws Exception {
        assertThat(configuredScriptPath).isEqualTo("/home/ravindra/sqlmap/sqlmap.py");

        when(processRunner.checkAvailability()).thenReturn(
                new SqlmapStatusResponse(true, "sqlmap 1.10.12.28#dev", "Available in Ubuntu-D")
        );
        mockMvc.perform(get("/api/tools/sqlmap/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.available").value(true))
                .andExpect(jsonPath("$.version").value("sqlmap 1.10.12.28#dev"));

        SystemSqlmapProcessRunner realConfigRunner = new SystemSqlmapProcessRunner(
                "wsl.exe", "Ubuntu-D", "python3", "/home/ravindra/sqlmap/sqlmap.py", 65536
        );
        assertThat(realConfigRunner.toWslPath(Paths.get("C:\\Users\\test\\report.json")))
                .isEqualTo("/mnt/c/Users/test/report.json");

        SystemSqlmapProcessRunner unsafeConfigRunner = new SystemSqlmapProcessRunner(
                "wsl.exe", "Ubuntu-D;rm -rf /", "python3", "/home/ravindra/sqlmap/sqlmap.py", 65536
        );
        assertThat(unsafeConfigRunner.checkAvailability().available()).isFalse();
    }

    @Test
    void rejectsMissingAssessmentUnavailableToolWrongToolWrongEnvironmentAndUnconfirmedAuth() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();

        try {
            when(processRunner.checkAvailability()).thenReturn(
                    new SqlmapStatusResponse(true, "sqlmap 1.10.12.28#dev", "Available")
            );

            mockMvc.perform(post("/api/assessments/999999/sqlmap-executions")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isNotFound());

            Long localTargetId = createTarget("http://127.0.0.1:8080/items?id=" + Math.abs(UUID.randomUUID().hashCode() % 1000), "Local Lab");
            targetIds.add(localTargetId);

            Long nmapAssessmentId = createAssessment(localTargetId, "Nmap", "Direct Execution");
            assessmentIds.add(nmapAssessmentId);
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", nmapAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long stagingTargetId = createTarget("http://localhost:" + (4000 + Math.abs(UUID.randomUUID().hashCode() % 1000)), "Staging");
            targetIds.add(stagingTargetId);
            Long stagingSqlmapAssessmentId = createAssessment(stagingTargetId, "SQLmap", "Direct Execution");
            assessmentIds.add(stagingSqlmapAssessmentId);
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", stagingSqlmapAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long localSqlmapAssessmentId = createAssessment(localTargetId, "SQLmap", "Direct Execution");
            assessmentIds.add(localSqlmapAssessmentId);

            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", localSqlmapAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": false}"))
                    .andExpect(status().isBadRequest());

            when(processRunner.checkAvailability()).thenReturn(
                    new SqlmapStatusResponse(false, null, "SQLmap unavailable")
            );
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", localSqlmapAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isServiceUnavailable());
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    @Test
    void rejectsPublicIpPublicHostnameCidrAndInvalidUrlsAtApiBoundary() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();
        when(processRunner.checkAvailability()).thenReturn(
                new SqlmapStatusResponse(true, "sqlmap 1.10.12.28#dev", "Available")
        );

        try {
            Long publicIpTarget = createTarget("http://8.8.8.8/vuln?id=" + Math.abs(UUID.randomUUID().hashCode() % 1000), "Local Lab");
            targetIds.add(publicIpTarget);
            Long publicIpAssessment = createAssessment(publicIpTarget, "SQLmap", "Direct Execution");
            assessmentIds.add(publicIpAssessment);
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", publicIpAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long publicDnsTarget = createTarget("https://example.com/item?id=" + Math.abs(UUID.randomUUID().hashCode() % 1000), "Local Lab");
            targetIds.add(publicDnsTarget);
            Long publicDnsAssessment = createAssessment(publicDnsTarget, "SQLmap", "Direct Execution");
            assessmentIds.add(publicDnsAssessment);
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", publicDnsAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long cidrTarget = createTarget("http://192.168.1.0/24", "Local Lab");
            targetIds.add(cidrTarget);
            Long cidrAssessment = createAssessment(cidrTarget, "SQLmap", "Direct Execution");
            assessmentIds.add(cidrAssessment);
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", cidrAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long invalidUrlTarget = insertTargetBypassingUrlValidation("http://127.0.0.1/app?id=1;cat", "Local Lab");
            targetIds.add(invalidUrlTarget);
            Long invalidUrlAssessment = createAssessment(invalidUrlTarget, "SQLmap", "Direct Execution");
            assessmentIds.add(invalidUrlAssessment);
            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", invalidUrlAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    @Test
    void executesSqlmapWithConservativeArgsSavesJsonExtractsOpenFindingsAndPreservesPrivacy() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();
        SystemSqlmapProcessRunner helper = new SystemSqlmapProcessRunner("wsl.exe", "Ubuntu-D", "python3", "/home/ravindra/sqlmap/sqlmap.py", 65536);

        when(processRunner.checkAvailability()).thenReturn(
                new SqlmapStatusResponse(true, "sqlmap 1.10.12.28#dev", "Available")
        );
        when(processRunner.toWslPath(any(Path.class))).thenAnswer(inv -> helper.toWslPath(inv.getArgument(0, Path.class)));
        when(processRunner.startScan(anyList(), any(Path.class))).thenAnswer(invocation -> {
            Path reportPath = invocation.getArgument(1, Path.class);
            Files.writeString(reportPath, VALID_SQLMAP_REPORT_JSON, StandardCharsets.UTF_8);
            return new StubRunningProcess(0, "tested GET parameter 'id'", true);
        });

        try {
            String targetUrl = "http://localhost:" + (5000 + Math.abs(UUID.randomUUID().hashCode() % 1000)) + "/items?id=1&token=secret123";
            Long targetId = createTarget(targetUrl, "Local Lab");
            targetIds.add(targetId);
            Long assessmentId = createAssessment(targetId, "SQLmap", "Direct Execution");
            assessmentIds.add(assessmentId);

            MvcResult startResult = mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", assessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andExpect(jsonPath("$.assessmentId").value(assessmentId))
                    .andExpect(jsonPath("$.tool").value("SQLmap"))
                    .andExpect(jsonPath("$.targetHost").value("localhost"))
                    .andExpect(jsonPath("$.scanProfile").value("--batch --risk=1 --level=1 --ignore-redirects"))
                    .andReturn();

            Long executionId = ((Number) JsonPath.read(startResult.getResponse().getContentAsString(), "$.id")).longValue();
            String completedJson = pollUntilTerminalStatus(executionId);

            assertThat((String) JsonPath.read(completedJson, "$.status")).isEqualTo("Completed");
            assertThat((Number) JsonPath.read(completedJson, "$.exitCode")).isEqualTo(0);
            assertThat((Number) JsonPath.read(completedJson, "$.extractedFindingCount")).isEqualTo(1);
            assertThat((String) JsonPath.read(completedJson, "$.summaryMessage")).doesNotContain("secret123");
            Long reportId = ((Number) JsonPath.read(completedJson, "$.generatedReportId")).longValue();

            @SuppressWarnings("unchecked")
            ArgumentCaptor<List<String>> argsCaptor = ArgumentCaptor.forClass(List.class);
            ArgumentCaptor<Path> pathCaptor = ArgumentCaptor.forClass(Path.class);
            verify(processRunner, atLeastOnce()).startScan(argsCaptor.capture(), pathCaptor.capture());

            List<String> capturedArgs = argsCaptor.getValue();
            assertThat(capturedArgs).containsExactly(
                    "-u", targetUrl,
                    "--batch",
                    "--risk=1",
                    "--level=1",
                    "--ignore-redirects",
                    "--flush-session",
                    "--disable-coloring",
                    "--timeout=10",
                    "--retries=1",
                    "--output-dir", capturedArgs.get(11),
                    "--report-json", capturedArgs.get(13)
            );
            assertThat(capturedArgs).doesNotContain("--dbs", "--tables", "--dump", "--os-shell", "--sql-shell", "--file-read", "--file-write");
            assertThat(Files.exists(pathCaptor.getValue().getParent())).isFalse();

            mockMvc.perform(get("/api/assessments/{id}/findings", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1))
                    .andExpect(jsonPath("$[0].reportId").value(reportId))
                    .andExpect(jsonPath("$[0].sourceType").value("Imported"))
                    .andExpect(jsonPath("$[0].status").value("Open"));

            mockMvc.perform(delete("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isConflict());
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    @Test
    void handlesFailureOutputRedactionInvalidJsonTimeoutCancellationAndConcurrency() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();
        SystemSqlmapProcessRunner helper = new SystemSqlmapProcessRunner("wsl.exe", "Ubuntu-D", "python3", "/home/ravindra/sqlmap/sqlmap.py", 65536);

        when(processRunner.checkAvailability()).thenReturn(
                new SqlmapStatusResponse(true, "sqlmap 1.10.12.28#dev", "Available")
        );
        when(processRunner.toWslPath(any(Path.class))).thenAnswer(inv -> helper.toWslPath(inv.getArgument(0, Path.class)));

        try {
            Long targetId = createTarget("http://127.0.0.1:" + (6000 + Math.abs(UUID.randomUUID().hashCode() % 1000)) + "/login", "Local Lab");
            targetIds.add(targetId);

            // 1. Non-zero exit code + sensitive Cookie/query redaction
            Long failedAssessment = createAssessment(targetId, "SQLmap", "Direct Execution");
            assessmentIds.add(failedAssessment);
            when(processRunner.startScan(anyList(), any(Path.class)))
                    .thenReturn(new StubRunningProcess(1, "Connection error to http://127.0.0.1:8080/?token=mysecret Cookie: JSESSIONID=abc123", true));
            MvcResult res1 = mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", failedAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long exec1 = ((Number) JsonPath.read(res1.getResponse().getContentAsString(), "$.id")).longValue();
            String json1 = pollUntilTerminalStatus(exec1);
            assertThat((String) JsonPath.read(json1, "$.status")).isEqualTo("Failed");
            assertThat((String) JsonPath.read(json1, "$.summaryMessage"))
                    .doesNotContain("mysecret")
                    .doesNotContain("abc123")
                    .contains("<redacted>");

            // 2. Malformed JSON output
            Long badJsonAssessment = createAssessment(targetId, "SQLmap", "Direct Execution");
            assessmentIds.add(badJsonAssessment);
            when(processRunner.startScan(anyList(), any(Path.class))).thenAnswer(inv -> {
                Path reportPath = inv.getArgument(1, Path.class);
                Files.writeString(reportPath, "{corrupt json", StandardCharsets.UTF_8);
                return new StubRunningProcess(0, "done", true);
            });
            MvcResult res2 = mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", badJsonAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long exec2 = ((Number) JsonPath.read(res2.getResponse().getContentAsString(), "$.id")).longValue();
            assertThat((String) JsonPath.read(pollUntilTerminalStatus(exec2), "$.status")).isEqualTo("Failed");

            // 3. Timeout handling
            Long timeoutAssessment = createAssessment(targetId, "SQLmap", "Direct Execution");
            assessmentIds.add(timeoutAssessment);
            StubRunningProcess timeoutProcess = new StubRunningProcess(0, "", false);
            when(processRunner.startScan(anyList(), any(Path.class))).thenReturn(timeoutProcess);
            MvcResult res3 = mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", timeoutAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long exec3 = ((Number) JsonPath.read(res3.getResponse().getContentAsString(), "$.id")).longValue();
            assertThat((String) JsonPath.read(pollUntilTerminalStatus(exec3), "$.status")).isEqualTo("Failed");
            assertThat(timeoutProcess.wasDestroyed()).isTrue();

            // 4. Concurrent prevention + cancellation
            Long cancelAssessment = createAssessment(targetId, "SQLmap", "Direct Execution");
            assessmentIds.add(cancelAssessment);
            CountDownLatch startedLatch = new CountDownLatch(1);
            BlockingRunningProcess blockingProcess = new BlockingRunningProcess();
            when(processRunner.startScan(anyList(), any(Path.class))).thenAnswer(inv -> {
                startedLatch.countDown();
                return blockingProcess;
            });

            MvcResult cancelStart = mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", cancelAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long cancelExecId = ((Number) JsonPath.read(cancelStart.getResponse().getContentAsString(), "$.id")).longValue();

            assertThat(startedLatch.await(3, TimeUnit.SECONDS)).isTrue();

            mockMvc.perform(post("/api/assessments/{id}/sqlmap-executions", cancelAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isConflict());

            mockMvc.perform(post("/api/sqlmap-executions/{executionId}/cancel", cancelExecId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Cancelled"));

            assertThat((String) JsonPath.read(pollUntilTerminalStatus(cancelExecId), "$.status")).isEqualTo("Cancelled");
            assertThat(blockingProcess.wasDestroyed()).isTrue();
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    private static final class StubRunningProcess implements SqlmapProcessRunner.RunningProcess {
        private final int exitCode;
        private final String output;
        private final boolean completesWithinTimeout;
        private final AtomicBoolean destroyed = new AtomicBoolean(false);

        private StubRunningProcess(int exitCode, String output, boolean completesWithinTimeout) {
            this.exitCode = exitCode;
            this.output = output;
            this.completesWithinTimeout = completesWithinTimeout;
        }

        @Override
        public boolean waitFor(long timeout, TimeUnit unit) {
            return completesWithinTimeout;
        }

        @Override
        public int exitValue() {
            return exitCode;
        }

        @Override
        public void destroyForcibly() {
            destroyed.set(true);
        }

        @Override
        public String getSanitizedOutputSummary() {
            return output;
        }

        private boolean wasDestroyed() {
            return destroyed.get();
        }
    }

    private static final class BlockingRunningProcess implements SqlmapProcessRunner.RunningProcess {
        private final CountDownLatch latch = new CountDownLatch(1);
        private final AtomicBoolean destroyed = new AtomicBoolean(false);

        @Override
        public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            return latch.await(timeout, unit);
        }

        @Override
        public int exitValue() {
            return 137;
        }

        @Override
        public void destroyForcibly() {
            destroyed.set(true);
            latch.countDown();
        }

        @Override
        public String getSanitizedOutputSummary() {
            return "";
        }

        private boolean wasDestroyed() {
            return destroyed.get();
        }
    }
}
