package com.websec.platform.dto;

/**
 * Safe availability response for the configured Nmap executable.
 * Does not expose raw server filesystem paths.
 */
public record NmapStatusResponse(
        boolean available,
        String version,
        String message
) {
}
