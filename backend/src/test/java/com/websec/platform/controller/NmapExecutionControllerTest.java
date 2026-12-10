package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.dto.NmapStatusResponse;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentExecution;
import com.websec.platform.entity.Target;
import com.websec.platform.repository.AssessmentExecutionRepository;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import com.websec.platform.repository.TargetRepository;
import com.websec.platform.service.NmapProcessRunner;
import com.websec.platform.service.SystemNmapProcessRunner;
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
        "app.reports.storage-dir=${java.io.tmpdir}/websec-test-nmap-reports",
        "app.tools.nmap.timeout-seconds=5"
})
@AutoConfigureMockMvc
class NmapExecutionControllerTest {

    private static final String VALID_NMAP_XML_WITH_DUPLICATE = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE nmaprun>
            <nmaprun scanner="nmap" args="nmap -sV -T3 --top-ports 100 -oX out.xml 127.0.0.1" version="7.993">
              <host>
                <status state="up" reason="localhost-response"/>
                <address addr="127.0.0.1" addrtype="ipv4"/>
                <ports>
                  <port protocol="tcp" portid="8080">
                    <state state="open" reason="syn-ack"/>
                    <service name="http" product="Apache Tomcat" version="10.1"/>
                  </port>
                  <port protocol="tcp" portid="8080">
                    <state state="open" reason="syn-ack"/>
                    <service name="http" product="Apache Tomcat" version="10.1"/>
                  </port>
                </ports>
              </host>
            </nmaprun>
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

    @Value("${app.tools.nmap.executable}")
    private String configuredExecutableProperty;

    @MockitoBean
    private NmapProcessRunner processRunner;

    private Long createTarget(String url, String environmentType) throws Exception {
        String body = """
                {
                  "targetName": "Nmap Execution Test Target",
                  "targetUrl": "%s",
                  "environmentType": "%s",
                  "authorizationConfirmed": true,
                  "authorizationNotes": "Phase 4.5.1 test authorization"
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
                  "assessmentName": "Nmap Execution Test %s",
                  "targetId": %d,
                  "assessmentTool": "%s",
                  "assessmentMode": "%s",
                  "description": "Phase 4.5.1 test assessment",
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

    private Long insertTargetBypassingUrlValidation(String invalidOrBlockedUrl, String environmentType) {
        Target target = new Target();
        target.setTargetName("Blocked Target " + UUID.randomUUID());
        target.setTargetUrl(invalidOrBlockedUrl);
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
            MvcResult res = mockMvc.perform(get("/api/nmap-executions/{executionId}", executionId))
                    .andExpect(status().isOk())
                    .andReturn();
            String json = res.getResponse().getContentAsString();
            String statusValue = JsonPath.read(json, "$.status");
            if (!"Pending".equals(statusValue) && !"Running".equals(statusValue)) {
                return json;
            }
            Thread.sleep(25L);
        }
        throw new AssertionError("Timed out waiting for execution " + executionId + " to reach a terminal state.");
    }

    @Test
    void nmapStatusReturnsAvailableAndUnavailableStatesAndMissingExplicitPathSafely() {
        assertThat(configuredExecutableProperty).isNotBlank();

        when(processRunner.checkAvailability()).thenReturn(
                new NmapStatusResponse(true, "Nmap version 7.993", "Nmap is available.")
        );
        try {
            mockMvc.perform(get("/api/tools/nmap/status"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.available").value(true))
                    .andExpect(jsonPath("$.version").value("Nmap version 7.993"));
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }

        when(processRunner.checkAvailability()).thenReturn(
                new NmapStatusResponse(false, null, "Nmap executable is unavailable.")
        );
        try {
            mockMvc.perform(get("/api/tools/nmap/status"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.available").value(false));
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }

        SystemNmapProcessRunner missingPathRunner = new SystemNmapProcessRunner(
                "Z:\\nonexistent\\nmap.exe",
                65536
        );
        NmapStatusResponse missingStatus = missingPathRunner.checkAvailability();
        assertThat(missingStatus.available()).isFalse();
    }

    @Test
    void rejectsMissingAssessmentUnavailableToolWrongToolWrongEnvironmentAndUnconfirmedAuth() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();

        try {
            when(processRunner.checkAvailability()).thenReturn(
                    new NmapStatusResponse(true, "Nmap version 7.993", "Available")
            );

            mockMvc.perform(post("/api/assessments/999999/nmap-executions")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isNotFound());

            Long localTargetId = createTarget("http://127.0.0.1:" + (3000 + Math.abs(UUID.randomUUID().hashCode() % 1000)), "Local Lab");
            targetIds.add(localTargetId);

            Long burpAssessmentId = createAssessment(localTargetId, "Burp Suite", "Direct Execution");
            assessmentIds.add(burpAssessmentId);
            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", burpAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long stagingTargetId = createTarget("http://localhost:" + (4000 + Math.abs(UUID.randomUUID().hashCode() % 1000)), "Staging");
            targetIds.add(stagingTargetId);
            Long stagingNmapAssessmentId = createAssessment(stagingTargetId, "Nmap", "Direct Execution");
            assessmentIds.add(stagingNmapAssessmentId);
            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", stagingNmapAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long localNmapAssessmentId = createAssessment(localTargetId, "Nmap", "Direct Execution");
            assessmentIds.add(localNmapAssessmentId);

            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", localNmapAssessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": false}"))
                    .andExpect(status().isBadRequest());

            when(processRunner.checkAvailability()).thenReturn(
                    new NmapStatusResponse(false, null, "Nmap unavailable")
            );
            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", localNmapAssessmentId)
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
                new NmapStatusResponse(true, "Nmap version 7.993", "Available")
        );

        try {
            Long publicIpTarget = createTarget("http://8.8.8.8/" + UUID.randomUUID(), "Local Lab");
            targetIds.add(publicIpTarget);
            Long publicIpAssessment = createAssessment(publicIpTarget, "Nmap", "Direct Execution");
            assessmentIds.add(publicIpAssessment);

            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", publicIpAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long publicDnsTarget = createTarget("https://example.com/" + UUID.randomUUID(), "Local Lab");
            targetIds.add(publicDnsTarget);
            Long publicDnsAssessment = createAssessment(publicDnsTarget, "Nmap", "Direct Execution");
            assessmentIds.add(publicDnsAssessment);

            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", publicDnsAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long cidrTarget = createTarget("http://192.168.1.0/24", "Local Lab");
            targetIds.add(cidrTarget);
            Long cidrAssessment = createAssessment(cidrTarget, "Nmap", "Direct Execution");
            assessmentIds.add(cidrAssessment);

            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", cidrAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());

            Long invalidUrlTarget = insertTargetBypassingUrlValidation("ftp://127.0.0.1/" + UUID.randomUUID(), "Local Lab");
            targetIds.add(invalidUrlTarget);
            Long invalidUrlAssessment = createAssessment(invalidUrlTarget, "Nmap", "Direct Execution");
            assessmentIds.add(invalidUrlAssessment);

            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", invalidUrlAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isBadRequest());
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    @Test
    void executesNmapSavesXmlExtractsDeduplicatedFindingsAndUpdatesExecutionHistory() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();

        when(processRunner.checkAvailability()).thenReturn(
                new NmapStatusResponse(true, "Nmap version 7.993", "Available")
        );
        when(processRunner.startScan(anyList(), any(Path.class))).thenAnswer(invocation -> {
            Path outputPath = invocation.getArgument(1, Path.class);
            Files.writeString(outputPath, VALID_NMAP_XML_WITH_DUPLICATE, StandardCharsets.UTF_8);
            return new StubRunningProcess(0, "Nmap done: 1 IP address (1 host up) scanned", true);
        });

        try {
            Long targetId = createTarget("http://localhost:" + (5000 + Math.abs(UUID.randomUUID().hashCode() % 1000)), "Local Lab");
            targetIds.add(targetId);
            Long assessmentId = createAssessment(targetId, "Nmap", "Direct Execution");
            assessmentIds.add(assessmentId);

            MvcResult startResult = mockMvc.perform(post("/api/assessments/{id}/nmap-executions", assessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andExpect(jsonPath("$.assessmentId").value(assessmentId))
                    .andExpect(jsonPath("$.tool").value("Nmap"))
                    .andExpect(jsonPath("$.scanProfile").value("-sV -T3 --top-ports 100"))
                    .andReturn();

            Long executionId = ((Number) JsonPath.read(startResult.getResponse().getContentAsString(), "$.id")).longValue();
            String completedJson = pollUntilTerminalStatus(executionId);

            assertThat((String) JsonPath.read(completedJson, "$.status")).isEqualTo("Completed");
            assertThat((Number) JsonPath.read(completedJson, "$.exitCode")).isEqualTo(0);
            assertThat((Number) JsonPath.read(completedJson, "$.extractedFindingCount")).isEqualTo(1);
            Long reportId = ((Number) JsonPath.read(completedJson, "$.generatedReportId")).longValue();
            assertThat(reportId).isPositive();

            @SuppressWarnings("unchecked")
            ArgumentCaptor<List<String>> argsCaptor = ArgumentCaptor.forClass(List.class);
            ArgumentCaptor<Path> pathCaptor = ArgumentCaptor.forClass(Path.class);
            verify(processRunner, atLeastOnce()).startScan(argsCaptor.capture(), pathCaptor.capture());

            List<String> capturedArgs = argsCaptor.getValue();
            assertThat(capturedArgs).hasSize(7);
            assertThat(capturedArgs.subList(0, 5)).containsExactly("-sV", "-T3", "--top-ports", "100", "-oX");
            assertThat(capturedArgs.get(6)).isEqualTo("127.0.0.1");
            assertThat(Files.exists(pathCaptor.getValue())).isFalse();

            mockMvc.perform(get("/api/assessments/{id}/nmap-executions", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$[0].id").value(executionId))
                    .andExpect(jsonPath("$[0].status").value("Completed"));

            mockMvc.perform(get("/api/assessments/{id}/findings", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1))
                    .andExpect(jsonPath("$[0].reportId").value(reportId))
                    .andExpect(jsonPath("$[0].sourceType").value("Imported"));

            mockMvc.perform(get("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Completed"));

            mockMvc.perform(delete("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isConflict());
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    @Test
    void handlesNonZeroExitAndEmptyXmlOutputAsFailed() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();

        when(processRunner.checkAvailability()).thenReturn(
                new NmapStatusResponse(true, "Nmap version 7.993", "Available")
        );

        try {
            Long targetId = createTarget("http://127.0.0.1:" + (6000 + Math.abs(UUID.randomUUID().hashCode() % 1000)), "Local Lab");
            targetIds.add(targetId);

            Long nonZeroAssessment = createAssessment(targetId, "Nmap", "Direct Execution");
            assessmentIds.add(nonZeroAssessment);
            when(processRunner.startScan(anyList(), any(Path.class)))
                    .thenReturn(new StubRunningProcess(2, "QUITTING! Permission error.", true));

            MvcResult res1 = mockMvc.perform(post("/api/assessments/{id}/nmap-executions", nonZeroAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long exec1 = ((Number) JsonPath.read(res1.getResponse().getContentAsString(), "$.id")).longValue();
            String json1 = pollUntilTerminalStatus(exec1);
            assertThat((String) JsonPath.read(json1, "$.status")).isEqualTo("Failed");
            assertThat((Number) JsonPath.read(json1, "$.exitCode")).isEqualTo(2);

            Long invalidXmlAssessment = createAssessment(targetId, "Nmap", "Direct Execution");
            assessmentIds.add(invalidXmlAssessment);
            when(processRunner.startScan(anyList(), any(Path.class))).thenAnswer(invocation -> {
                Path outputPath = invocation.getArgument(1, Path.class);
                Files.writeString(outputPath, "<not-nmap-xml></not-nmap-xml>", StandardCharsets.UTF_8);
                return new StubRunningProcess(0, "Nmap done", true);
            });

            MvcResult res2 = mockMvc.perform(post("/api/assessments/{id}/nmap-executions", invalidXmlAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long exec2 = ((Number) JsonPath.read(res2.getResponse().getContentAsString(), "$.id")).longValue();
            String json2 = pollUntilTerminalStatus(exec2);
            assertThat((String) JsonPath.read(json2, "$.status")).isEqualTo("Failed");
            assertThat(findingRepository.findFiltered(invalidXmlAssessment, null, null, null, null, null, null))
                    .isEmpty();
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    @Test
    void handlesTimeoutCancellationAndConcurrentExecutionPrevention() throws Exception {
        List<Long> targetIds = new ArrayList<>();
        List<Long> assessmentIds = new ArrayList<>();

        when(processRunner.checkAvailability()).thenReturn(
                new NmapStatusResponse(true, "Nmap version 7.993", "Available")
        );

        try {
            Long targetId = createTarget("http://localhost:" + (7000 + Math.abs(UUID.randomUUID().hashCode() % 1000)), "Local Lab");
            targetIds.add(targetId);

            Long timeoutAssessment = createAssessment(targetId, "Nmap", "Direct Execution");
            assessmentIds.add(timeoutAssessment);
            StubRunningProcess timeoutProcess = new StubRunningProcess(0, "", false);
            when(processRunner.startScan(anyList(), any(Path.class))).thenReturn(timeoutProcess);

            MvcResult timeoutStart = mockMvc.perform(post("/api/assessments/{id}/nmap-executions", timeoutAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long timeoutExecId = ((Number) JsonPath.read(timeoutStart.getResponse().getContentAsString(), "$.id")).longValue();
            String timeoutJson = pollUntilTerminalStatus(timeoutExecId);
            assertThat((String) JsonPath.read(timeoutJson, "$.status")).isEqualTo("Failed");
            assertThat((String) JsonPath.read(timeoutJson, "$.summaryMessage")).contains("timed out");
            assertThat(timeoutProcess.wasDestroyed()).isTrue();

            Long cancelAssessment = createAssessment(targetId, "Nmap", "Direct Execution");
            assessmentIds.add(cancelAssessment);
            CountDownLatch startedLatch = new CountDownLatch(1);
            BlockingRunningProcess blockingProcess = new BlockingRunningProcess();
            when(processRunner.startScan(anyList(), any(Path.class))).thenAnswer(invocation -> {
                startedLatch.countDown();
                return blockingProcess;
            });

            MvcResult cancelStart = mockMvc.perform(post("/api/assessments/{id}/nmap-executions", cancelAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isAccepted())
                    .andReturn();
            Long cancelExecId = ((Number) JsonPath.read(cancelStart.getResponse().getContentAsString(), "$.id")).longValue();

            assertThat(startedLatch.await(3, TimeUnit.SECONDS)).isTrue();

            mockMvc.perform(post("/api/assessments/{id}/nmap-executions", cancelAssessment)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"authorizationConfirmed\": true}"))
                    .andExpect(status().isConflict());

            mockMvc.perform(post("/api/nmap-executions/{executionId}/cancel", cancelExecId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("Cancelled"));

            String cancelledJson = pollUntilTerminalStatus(cancelExecId);
            assertThat((String) JsonPath.read(cancelledJson, "$.status")).isEqualTo("Cancelled");
            assertThat(blockingProcess.wasDestroyed()).isTrue();
        } finally {
            cleanupRecords(assessmentIds, targetIds);
        }
    }

    private static final class StubRunningProcess implements NmapProcessRunner.RunningProcess {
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

    private static final class BlockingRunningProcess implements NmapProcessRunner.RunningProcess {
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
