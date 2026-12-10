package com.websec.platform.controller;

import com.jayway.jsonpath.JsonPath;
import com.websec.platform.repository.TargetRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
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
class TargetControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private TargetRepository targetRepository;

    @Test
    void mysqlDatabaseConnectionIsHealthy() throws Exception {
        try (Connection connection = dataSource.getConnection()) {
            assertThat(connection.isValid(2)).isTrue();
            DatabaseMetaData metaData = connection.getMetaData();
            assertThat(metaData.getDatabaseProductName()).containsIgnoringCase("MySQL");
            assertThat(connection.getCatalog()).isEqualTo("websec_db");
        }
    }

    @Test
    void crudLifecycleCreatesReadsUpdatesAndDeletesTarget() throws Exception {
        String uniqueSuffix = UUID.randomUUID().toString();
        String initialUrl = "http://localhost:3000/lab-" + uniqueSuffix;
        String updatedUrl = "https://staging-" + uniqueSuffix + ".local";
        Long createdId = null;

        try {
            String createBody = """
                    {
                      "targetName": "Juice Shop Lab",
                      "targetUrl": "%s",
                      "environmentType": "Local Lab",
                      "authorizationConfirmed": true,
                      "authorizationNotes": "Approved academic lab instance"
                    }
                    """.formatted(initialUrl);

            MvcResult createResult = mockMvc.perform(post("/api/targets")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(createBody))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.id").isNumber())
                    .andExpect(jsonPath("$.targetName").value("Juice Shop Lab"))
                    .andExpect(jsonPath("$.targetUrl").value(initialUrl))
                    .andExpect(jsonPath("$.environmentType").value("Local Lab"))
                    .andExpect(jsonPath("$.authorizationConfirmed").value(true))
                    .andExpect(jsonPath("$.authorizationNotes").value("Approved academic lab instance"))
                    .andExpect(jsonPath("$.createdAt").isNotEmpty())
                    .andExpect(jsonPath("$.updatedAt").isNotEmpty())
                    .andReturn();

            Number idValue = JsonPath.read(createResult.getResponse().getContentAsString(), "$.id");
            createdId = idValue.longValue();

            // Verify GET /api/targets returns the newly created target
            mockMvc.perform(get("/api/targets"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$[*].targetUrl", hasItem(initialUrl)));

            // Verify GET /api/targets/{id}
            mockMvc.perform(get("/api/targets/{id}", createdId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(createdId))
                    .andExpect(jsonPath("$.targetName").value("Juice Shop Lab"));

            // Verify PUT /api/targets/{id}
            String updateBody = """
                    {
                      "targetName": "Juice Shop Staging",
                      "targetUrl": "%s",
                      "environmentType": "Staging",
                      "authorizationConfirmed": false,
                      "authorizationNotes": "Re-confirming scope for staging"
                    }
                    """.formatted(updatedUrl);

            mockMvc.perform(put("/api/targets/{id}", createdId)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(updateBody))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.id").value(createdId))
                    .andExpect(jsonPath("$.targetName").value("Juice Shop Staging"))
                    .andExpect(jsonPath("$.targetUrl").value(updatedUrl))
                    .andExpect(jsonPath("$.environmentType").value("Staging"))
                    .andExpect(jsonPath("$.authorizationConfirmed").value(false))
                    .andExpect(jsonPath("$.authorizationNotes").value("Re-confirming scope for staging"));

            // Verify DELETE /api/targets/{id}
            mockMvc.perform(delete("/api/targets/{id}", createdId))
                    .andExpect(status().isNoContent());

            // Verify deleted target returns 404
            mockMvc.perform(get("/api/targets/{id}", createdId))
                    .andExpect(status().isNotFound());

            createdId = null;
        } finally {
            if (createdId != null && targetRepository.existsById(createdId)) {
                targetRepository.deleteById(createdId);
            }
        }
    }

    @Test
    void rejectInvalidUrlAndMissingRequiredFields() throws Exception {
        String invalidUrlBody = """
                {
                  "targetName": "Invalid Scheme Target",
                  "targetUrl": "ftp://example.local/files",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": true
                }
                """;

        mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidUrlBody))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Validation failed"));

        String malformedUrlBody = """
                {
                  "targetName": "Malformed URL Target",
                  "targetUrl": "not-a-valid-url",
                  "environmentType": "Local Lab",
                  "authorizationConfirmed": true
                }
                """;

        mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(malformedUrlBody))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Validation failed"));

        String missingFieldsBody = """
                {
                  "targetName": "   ",
                  "targetUrl": "",
                  "environmentType": null,
                  "authorizationConfirmed": null
                }
                """;

        mockMvc.perform(post("/api/targets")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(missingFieldsBody))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Validation failed"));
    }

    @Test
    void rejectDuplicateTargetUrl() throws Exception {
        String uniqueUrl = "https://duplicate-check-" + UUID.randomUUID() + ".local";
        Long createdId = null;

        try {
            String firstBody = """
                    {
                      "targetName": "Primary Lab Target",
                      "targetUrl": "%s/",
                      "environmentType": "Local Lab",
                      "authorizationConfirmed": true
                    }
                    """.formatted(uniqueUrl);

            MvcResult createResult = mockMvc.perform(post("/api/targets")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(firstBody))
                    .andExpect(status().isCreated())
                    .andReturn();

            Number idValue = JsonPath.read(createResult.getResponse().getContentAsString(), "$.id");
            createdId = idValue.longValue();

            String duplicateBody = """
                    {
                      "targetName": "Duplicate Lab Target",
                      "targetUrl": "%s",
                      "environmentType": "Staging",
                      "authorizationConfirmed": true
                    }
                    """.formatted(uniqueUrl.toUpperCase());

            mockMvc.perform(post("/api/targets")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(duplicateBody))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.error").value("Duplicate target"));
        } finally {
            if (createdId != null && targetRepository.existsById(createdId)) {
                targetRepository.deleteById(createdId);
            }
        }
    }
}
