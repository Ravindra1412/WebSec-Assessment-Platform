package com.websec.platform.exception;

/**
 * Thrown when an uploaded report exceeds the configured maximum file size.
 */
public class ReportTooLargeException extends RuntimeException {

    public ReportTooLargeException(long maxBytes) {
        super("Uploaded file exceeds the maximum allowed size of " + (maxBytes / (1024 * 1024)) + " MB.");
    }
}
