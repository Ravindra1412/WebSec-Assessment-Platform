package com.websec.platform.exception;

/**
 * Thrown when a required external security tool executable is unavailable or misconfigured.
 */
public class ToolUnavailableException extends RuntimeException {

    public ToolUnavailableException(String message) {
        super(message);
    }
}
