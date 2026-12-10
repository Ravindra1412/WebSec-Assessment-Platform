package com.websec.platform.exception;

/**
 * Thrown when an assessment already has an active Nmap execution in progress.
 */
public class ConcurrentExecutionException extends RuntimeException {

    public ConcurrentExecutionException(Long assessmentId) {
        super("An active execution is already running or pending for assessment id: " + assessmentId);
    }
}
