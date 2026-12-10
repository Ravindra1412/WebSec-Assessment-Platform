package com.websec.platform.exception;

/**
 * Thrown when local report storage read, write, or delete operations fail.
 */
public class ReportStorageException extends RuntimeException {

    public ReportStorageException(String message, Throwable cause) {
        super(message, cause);
    }

    public ReportStorageException(String message) {
        super(message);
    }
}
