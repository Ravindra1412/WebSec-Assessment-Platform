package com.websec.platform.dto;

/**
 * Reports whether controlled SQLmap execution via Ubuntu-D WSL is available on this host.
 */
public record SqlmapStatusResponse(
        boolean available,
        String version,
        String message
) {
}
