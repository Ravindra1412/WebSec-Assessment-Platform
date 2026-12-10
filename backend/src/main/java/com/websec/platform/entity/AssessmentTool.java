package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Faculty-approved security tools supported for assessment planning.
 */
public enum AssessmentTool {
    NMAP("Nmap"),
    BURP_SUITE("Burp Suite"),
    OPENVAS("OpenVAS"),
    SQLMAP("SQLmap"),
    WIRESHARK("Wireshark");

    private final String displayName;

    AssessmentTool(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static AssessmentTool fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (AssessmentTool tool : values()) {
            if (tool.displayName.equalsIgnoreCase(normalized) || tool.name().equalsIgnoreCase(normalized)) {
                return tool;
            }
        }
        throw new IllegalArgumentException(
                "Invalid assessment tool '" + value + "'. Allowed tools: Nmap, Burp Suite, OpenVAS, SQLmap, Wireshark.");
    }
}
