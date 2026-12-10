package com.websec.platform.exception;

/**
 * Thrown when an Nmap execution request fails target, tool, environment, or authorization validation.
 */
public class InvalidExecutionException extends RuntimeException {

    public InvalidExecutionException(String message) {
        super(message);
    }
}
