package com.websec.platform.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Centralized REST exception handler returning structured JSON errors.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(TargetNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleTargetNotFound(TargetNotFoundException ex) {
        return buildErrorResponse(HttpStatus.NOT_FOUND, "Target not found", ex.getMessage());
    }

    @ExceptionHandler(AssessmentNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleAssessmentNotFound(AssessmentNotFoundException ex) {
        return buildErrorResponse(HttpStatus.NOT_FOUND, "Assessment not found", ex.getMessage());
    }

    @ExceptionHandler(ReportNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleReportNotFound(ReportNotFoundException ex) {
        return buildErrorResponse(HttpStatus.NOT_FOUND, "Report not found", ex.getMessage());
    }

    @ExceptionHandler(FindingNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleFindingNotFound(FindingNotFoundException ex) {
        return buildErrorResponse(HttpStatus.NOT_FOUND, "Finding not found", ex.getMessage());
    }

    @ExceptionHandler(ExecutionNotFoundException.class)
    public ResponseEntity<Map<String, Object>> handleExecutionNotFound(ExecutionNotFoundException ex) {
        return buildErrorResponse(HttpStatus.NOT_FOUND, "Execution not found", ex.getMessage());
    }

    @ExceptionHandler(DuplicateTargetException.class)
    public ResponseEntity<Map<String, Object>> handleDuplicateTarget(DuplicateTargetException ex) {
        return buildErrorResponse(HttpStatus.CONFLICT, "Duplicate target", ex.getMessage());
    }

    @ExceptionHandler(TargetInUseException.class)
    public ResponseEntity<Map<String, Object>> handleTargetInUse(TargetInUseException ex) {
        return buildErrorResponse(HttpStatus.CONFLICT, "Target has assessment history", ex.getMessage());
    }

    @ExceptionHandler(AssessmentInUseException.class)
    public ResponseEntity<Map<String, Object>> handleAssessmentInUse(AssessmentInUseException ex) {
        return buildErrorResponse(HttpStatus.CONFLICT, "Assessment has uploaded reports", ex.getMessage());
    }

    @ExceptionHandler(ReportInUseException.class)
    public ResponseEntity<Map<String, Object>> handleReportInUse(ReportInUseException ex) {
        return buildErrorResponse(HttpStatus.CONFLICT, "Report has linked findings", ex.getMessage());
    }

    @ExceptionHandler(ConcurrentExecutionException.class)
    public ResponseEntity<Map<String, Object>> handleConcurrentExecution(ConcurrentExecutionException ex) {
        return buildErrorResponse(HttpStatus.CONFLICT, "Execution already in progress", ex.getMessage());
    }

    @ExceptionHandler(InvalidExecutionStateException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidExecutionState(InvalidExecutionStateException ex) {
        return buildErrorResponse(HttpStatus.CONFLICT, "Invalid execution state", ex.getMessage());
    }

    @ExceptionHandler(InvalidExecutionException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidExecution(InvalidExecutionException ex) {
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Invalid execution request", ex.getMessage());
    }

    @ExceptionHandler(ToolUnavailableException.class)
    public ResponseEntity<Map<String, Object>> handleToolUnavailable(ToolUnavailableException ex) {
        return buildErrorResponse(HttpStatus.SERVICE_UNAVAILABLE, "Security tool unavailable", ex.getMessage());
    }

    @ExceptionHandler(InvalidFindingReferenceException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidFindingReference(InvalidFindingReferenceException ex) {
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Invalid finding reference", ex.getMessage());
    }

    @ExceptionHandler(InvalidReportException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidReport(InvalidReportException ex) {
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Invalid report", ex.getMessage());
    }

    @ExceptionHandler(MissingServletRequestPartException.class)
    public ResponseEntity<Map<String, Object>> handleMissingUploadPart(MissingServletRequestPartException ex) {
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Invalid upload request", "A report file ('file') is required.");
    }

    @ExceptionHandler({ReportTooLargeException.class, MaxUploadSizeExceededException.class})
    public ResponseEntity<Map<String, Object>> handleFileTooLarge(Exception ex) {
        String message = ex instanceof ReportTooLargeException
                ? ex.getMessage()
                : "Uploaded file exceeds the configured maximum upload size.";
        return buildErrorResponse(HttpStatus.CONTENT_TOO_LARGE, "File too large", message);
    }

    @ExceptionHandler(ReportStorageException.class)
    public ResponseEntity<Map<String, Object>> handleReportStorageError(ReportStorageException ex) {
        log.error("Report storage error", ex);
        return buildErrorResponse(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "Report storage error",
                "Unable to process the report file in storage."
        );
    }

    @ExceptionHandler(TargetAuthorizationException.class)
    public ResponseEntity<Map<String, Object>> handleTargetAuthorization(TargetAuthorizationException ex) {
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Authorization required", ex.getMessage());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidationError(MethodArgumentNotValidException ex) {
        var errors = ex.getBindingResult().getFieldErrors().stream()
                .map(err -> err.getField() + ": " + err.getDefaultMessage())
                .toList();
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Validation failed", errors);
    }

    @ExceptionHandler({IllegalArgumentException.class, MethodArgumentTypeMismatchException.class})
    public ResponseEntity<Map<String, Object>> handleInvalidParameter(Exception ex) {
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Invalid parameter", ex.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleMalformedRequest(HttpMessageNotReadableException ex) {
        String message = "Invalid request body. Check JSON syntax and allowed field values.";
        if (ex.getMostSpecificCause() instanceof IllegalArgumentException cause && cause.getMessage() != null) {
            message = cause.getMessage();
        }
        return buildErrorResponse(HttpStatus.BAD_REQUEST, "Invalid request", message);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleGenericError(Exception ex) {
        log.error("Unhandled exception caught by GlobalExceptionHandler", ex);
        return buildErrorResponse(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "Internal server error",
                "An unexpected error occurred."
        );
    }

    private ResponseEntity<Map<String, Object>> buildErrorResponse(HttpStatus status, String error, Object message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", status.value());
        body.put("error", error);
        body.put("message", message);
        body.put("timestamp", Instant.now());
        return ResponseEntity.status(status).body(body);
    }
}
