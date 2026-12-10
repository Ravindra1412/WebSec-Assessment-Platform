package com.websec.platform.exception;

/**
 * Thrown when assessment creation is rejected due to missing target authorization declaration.
 */
public class TargetAuthorizationException extends RuntimeException {

    public TargetAuthorizationException(String message) {
        super(message);
    }
}
