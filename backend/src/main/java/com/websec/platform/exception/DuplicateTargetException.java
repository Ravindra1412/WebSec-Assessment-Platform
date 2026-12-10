package com.websec.platform.exception;

/**
 * Thrown when attempting to register or update a target with a URL that already exists.
 */
public class DuplicateTargetException extends RuntimeException {

    public DuplicateTargetException(String targetUrl) {
        super("A target with URL '" + targetUrl + "' is already registered.");
    }
}
