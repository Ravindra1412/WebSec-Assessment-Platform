package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.TargetRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AssessmentControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TargetRepository targetRepository;

    @Autowired
    private AssessmentRepository assessmentRepository;

    private Long createTestTarget(boolean authorized) throws Exception {
        String url = "http://localhost:3000/assessment-test-" + UUID.randomUUID();
        String body = """
                {
                  "targetName": "Assessment Test Target",
                  "targetUrl": "%s",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": %s,
                  "authorizationNotes": "Phase 4.1 test target"
                }
                """.formatted(url, authorized);

        MvcResult result = mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andReturn();

        Number id = JsonPath.read(result.getResponse().getContentAsString(), "$.id");
        return id.longValue();
    }

    @Test
    void fullAssessmentLifecycleAndTargetProtectionWorkWithMysql() throws Exception {
        Long targetId = createTestTarget(true);
        List<Long> createdAssessmentIds = new ArrayList<>();

        try {
            // Create assessment (even if status=COMPLETED is injected in JSON, backend forces Pending)
            String createBody = """
                    {
                      "assessmentName": "Initial Nmap Recon Plan",
                      "targetId": %d,
                      "assessmentTool": "Nmap",
                      "assessmentMode": "Direct Execution",
                      "status": "Completed",
                      "description": "Planned port enumeration record",
                      "authorizationConfirmed": true
                    }
                    """.formatted(targetId);

            MvcResult createRes = mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(createBody))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.id").isNumber())
                    .andExpect(jsonPath("$.assessmentName").value("Initial Nmap Recon Plan"))
                    .andExpect(jsonPath("$.targetId").value(targetId))
                    .andExpect(jsonPath("$.targetName").value("Assessment Test Target"))
                    .andExpect(jsonPath("$.assessmentTool").value("Nmap"))
                    .andExpect(jsonPath("$.assessmentMode").value("Direct Execution"))
                    .andExpect(jsonPath("$.status").value("Pending"))
                    .andExpect(jsonPath("$.authorizationConfirmed").value(true))
                    .andExpect(jsonPath("$.createdAt").isNotEmpty())
                    .andExpect(jsonPath("$.startedAt").isEmpty())
                    .andExpect(jsonPath("$.completedAt").isEmpty())
                    .andReturn();

            Long assessmentId = ((Number) JsonPath.read(createRes.getResponse().getContentAsString(), "$.id")).longValue();
            createdAssessmentIds.add(assessmentId);

            // Create second assessment using Report Import mode and enum key
            String secondCreateBody = """
                    {
                      "assessmentName": "Burp XML Import Plan",
                      "targetId": %d,
                      "assessmentTool": "BURP_SUITE",
                      "assessmentMode": "REPORT_IMPORT",
                      "description": "Future report upload record",
                      "authorizationConfirmed": true
                    }
                    """.formatted(targetId);

            MvcResult secondRes = mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(secondCreateBody))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.assessmentTool").value("Burp Suite"))
                    .andExpect(jsonPath("$.assessmentMode").value("Report Import"))
                    .andExpect(jsonPath("$.status").value("Pending"))
                    .andReturn();

            Long secondAssessmentId = ((Number) JsonPath.read(secondRes.getResponse().getContentAsString(), "$.id")).longValue();
            createdAssessmentIds.add(secondAssessmentId);

            // GET /api/assessments list & filter
            mockMvc.perform(get("/api/assessments"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$[*].id", hasItem(assessmentId.intValue())))
                    .andExpect(jsonPath("$[*].id", hasItem(secondAssessmentId.intValue())));

            mockMvc.perform(get("/api/assessments")
                            .param("targetId", targetId.toString())
                            .param("tool", "Nmap")
                            .param("status", "Pending"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.length()").value(1))
                    .andExpect(jsonPath("$[0].id").value(assessmentId));

            // GET /api/assessments/{id}
            mockMvc.perform(get("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.assessmentName").value("Initial Nmap Recon Plan"));

            // PUT /api/assessments/{id} updates ONLY permitted metadata (name & description)
            String updateBody = """
                    {
                      "assessmentName": "Updated Nmap Recon Plan",
                      "description": "Updated scope description",
                      "assessmentTool": "SQLmap",
                      "assessmentMode": "Report Import",
                      "status": "Running",
                      "targetId": 999999
                    }
                    """;

            mockMvc.perform(put("/api/assessments/{id}", assessmentId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(updateBody))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.assessmentName").value("Updated Nmap Recon Plan"))
                    .andExpect(jsonPath("$.description").value("Updated scope description"))
                    .andExpect(jsonPath("$.assessmentTool").value("Nmap"))
                    .andExpect(jsonPath("$.assessmentMode").value("Direct Execution"))
                    .andExpect(jsonPath("$.status").value("Pending"))
                    .andExpect(jsonPath("$.targetId").value(targetId));

            // Deleting target while assessments exist must fail with 409 Conflict
            mockMvc.perform(delete("/api/targets/{id}", targetId))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error").value("Target has assessment history"));
            assertThat(targetRepository.existsById(targetId)).isTrue();

            // DELETE /api/assessments/{id} removes only the assessment, keeping target intact
            mockMvc.perform(delete("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isNoContent());
            createdAssessmentIds.remove(assessmentId);

            mockMvc.perform(get("/api/assessments/{id}", assessmentId))
                    .andExpect(status().isNotFound());
            assertThat(targetRepository.existsById(targetId)).isTrue();
        } finally {
            for (Long id : createdAssessmentIds) {
                if (assessmentRepository.existsById(id)) {
                    assessmentRepository.deleteById(id);
                }
            }
            if (targetRepository.existsById(targetId)) {
                targetRepository.deleteById(targetId);
            }
        }
    }

    @Test
    void rejectAssessmentCreationForMissingOrUnauthorizedTargetsAndInvalidEnums() throws Exception {
        Long unauthorizedTargetId = createTestTarget(false);
        Long authorizedTargetId = createTestTarget(true);

        try {
            // 1. Non-existent target ID -> 404 Not Found
            String missingTargetBody = """
                    {
                      "assessmentName": "Missing Target Test",
                      "targetId": 987654321,
                      "assessmentTool": "Nmap",
                      "assessmentMode": "Direct Execution",
                      "authorizationConfirmed": true
                    }
                    """;

            mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(missingTargetBody))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.error").value("Target not found"));

            // 2. Authorization confirmation is false -> 400 Bad Request
            String falseAuthBody = """
                    {
                      "assessmentName": "Unconfirmed Assessment",
                      "targetId": %d,
                      "assessmentTool": "SQLmap",
                      "assessmentMode": "Direct Execution",
                      "authorizationConfirmed": false
                    }
                    """.formatted(authorizedTargetId);

            mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(falseAuthBody))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("Validation failed"));

            // 3. Target itself is not marked authorized -> 400 Bad Request
            String unauthorizedTargetBody = """
                    {
                      "assessmentName": "Unauthorized Target Assessment",
                      "targetId": %d,
                      "assessmentTool": "OpenVAS",
                      "assessmentMode": "Report Import",
                      "authorizationConfirmed": true
                    }
                    """.formatted(unauthorizedTargetId);

            mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(unauthorizedTargetBody))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("Authorization required"));

            // 4. Invalid tool -> 400 Bad Request
            String invalidToolBody = """
                    {
                      "assessmentName": "Unapproved Tool Test",
                      "targetId": %d,
                      "assessmentTool": "Metasploit",
                      "assessmentMode": "Direct Execution",
                      "authorizationConfirmed": true
                    }
                    """.formatted(authorizedTargetId);

            mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(invalidToolBody))
                    .andExpect(status().isBadRequest());

            // 5. Invalid mode -> 400 Bad Request
            String invalidModeBody = """
                    {
                      "assessmentName": "Invalid Mode Test",
                      "targetId": %d,
                      "assessmentTool": "Wireshark",
                      "assessmentMode": "AutoExploit",
                      "authorizationConfirmed": true
                    }
                    """.formatted(authorizedTargetId);

            mockMvc.perform(post("/api/assessments")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(invalidModeBody))
                    .andExpect(status().isBadRequest());
        } finally {
            if (targetRepository.existsById(unauthorizedTargetId)) {
                targetRepository.deleteById(unauthorizedTargetId);
            }
            if (targetRepository.existsById(authorizedTargetId)) {
                targetRepository.deleteById(authorizedTargetId);
            }
        }
    }
}
