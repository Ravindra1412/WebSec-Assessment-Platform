package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Supported deployment environments for registered assessment targets.
 */
public enum EnvironmentType {
    LOCAL_LAB("Local Lab"),
    STAGING("Staging"),
    PRODUCTION("Production");

    private final String displayName;

    EnvironmentType(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static EnvironmentType fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (EnvironmentType type : values()) {
            if (type.displayName.equalsIgnoreCase(normalized) || type.name().equalsIgnoreCase(normalized)) {
                return type;
            }
        }
        throw new IllegalArgumentException(
                "Invalid environment type '" + value + "'. Allowed values: Local Lab, Staging, Production.");
    }
}
