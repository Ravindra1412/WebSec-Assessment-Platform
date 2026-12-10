package com.websec.platform.exception;

/**
 * Thrown when an Nmap assessment execution record cannot be found.
 */
public class ExecutionNotFoundException extends RuntimeException {

    public ExecutionNotFoundException(Long id) {
        super("Execution not found with id: " + id);
    }
}
