package com.websec.platform.exception;

/**
 * Thrown when an uploaded report fails empty, extension, or content-signature validation.
 */
public class InvalidReportException extends RuntimeException {

    public InvalidReportException(String message) {
        super(message);
    }
}
