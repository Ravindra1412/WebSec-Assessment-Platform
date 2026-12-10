package com.websec.platform.service;

import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.EnvironmentType;
import com.websec.platform.entity.Target;
import com.websec.platform.exception.InvalidExecutionException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Enforces safety rules for controlled SQLmap direct execution:
 * - Assessment tool must be SQLMAP
 * - Target environment must be LOCAL_LAB
 * - Explicit authorization declarations on target, assessment, and execution request
 * - Single HTTP/HTTPS URL only (no credentials, whitespace, wildcards, shells, CIDR ranges, or IP ranges)
 * - DNS resolution check rejecting public, link-local, any-local, and multicast addresses
 */
@Component
public class SqlmapTargetValidator {

    private static final Pattern DISALLOWED_URL_CHARS = Pattern.compile("[\\s\\p{Cntrl},;*?`$<>{}|\\\\]");
    private static final Pattern DISALLOWED_HOST_CHARS = Pattern.compile("[\\s\\p{Cntrl},;*?&|`$<>{}\\\\]");
    private static final Pattern CIDR_PATH_PATTERN = Pattern.compile("^/\\d{1,3}$");
    private static final Pattern IP_RANGE_OCTET_PATTERN = Pattern.compile(".*\\d+-\\d+.*");
    private static final Pattern IPV4_LITERAL = Pattern.compile("^(\\d{1,3}\\.){3}\\d{1,3}$");

    public record ValidatedSqlmapTarget(String host, String resolvedIp, String sanitizedUrl) {
    }

    private final NmapTargetValidator.HostResolver hostResolver;

    @Autowired
    public SqlmapTargetValidator() {
        this(InetAddress::getAllByName);
    }

    public SqlmapTargetValidator(NmapTargetValidator.HostResolver hostResolver) {
        this.hostResolver = hostResolver;
    }

    /**
     * Validates SQLmap assessment eligibility, authorization declarations, URL syntax, and local IP resolution.
     */
    public ValidatedSqlmapTarget validateForExecution(Assessment assessment, Boolean executionAuthorizationConfirmed) {
        if (assessment == null) {
            throw new InvalidExecutionException("Assessment must not be null.");
        }
        if (assessment.getAssessmentTool() != AssessmentTool.SQLMAP) {
            throw new InvalidExecutionException(
                    "Direct SQLmap execution is only permitted for assessments configured with the SQLmap tool."
            );
        }
        if (!Boolean.TRUE.equals(executionAuthorizationConfirmed)) {
            throw new InvalidExecutionException(
                    "Explicit authorization confirmation is required before running SQLmap."
            );
        }
        if (!Boolean.TRUE.equals(assessment.getAuthorizationConfirmed())) {
            throw new InvalidExecutionException(
                    "Assessment authorization declaration must be confirmed before execution."
            );
        }

        Target target = assessment.getTarget();
        if (target == null) {
            throw new InvalidExecutionException("Assessment has no associated target.");
        }
        if (target.getEnvironmentType() != EnvironmentType.LOCAL_LAB) {
            throw new InvalidExecutionException(
                    "Direct SQLmap execution is restricted to Local Lab targets. Public, Staging, and Production targets are blocked."
            );
        }
        if (!Boolean.TRUE.equals(target.getAuthorizationConfirmed())) {
            throw new InvalidExecutionException(
                    "Target authorization declaration must be confirmed before execution."
            );
        }

        ValidatedUrlComponents urlComponents = parseAndValidateUrl(target.getTargetUrl());
        String resolvedIp = resolveAndVerifyLocalAddress(urlComponents.host());
        return new ValidatedSqlmapTarget(urlComponents.host(), resolvedIp, urlComponents.normalizedUrl());
    }

    /**
     * Re-resolves and verifies the target immediately prior to launching SQLmap in WSL.
     */
    public ValidatedSqlmapTarget revalidateBeforeLaunch(Assessment assessment) {
        return validateForExecution(assessment, Boolean.TRUE);
    }

    ValidatedUrlComponents parseAndValidateUrl(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            throw new InvalidExecutionException("Target URL cannot be empty.");
        }

        String trimmed = targetUrl.trim();
        if (trimmed.startsWith("-")) {
            throw new InvalidExecutionException("Target URL format is invalid.");
        }

        // Allow '?' and '&' only as part of URL query syntax while rejecting wildcards, whitespace, and shell chars.
        if (hasUnsafeNonQueryChars(trimmed)) {
            throw new InvalidExecutionException(
                    "Target URL contains disallowed whitespace, wildcards, multiple targets, or special characters."
            );
        }

        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new InvalidExecutionException("Target URL is malformed.");
        }

        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new InvalidExecutionException("Target URL must use http or https scheme.");
        }
        if (uri.getRawUserInfo() != null) {
            throw new InvalidExecutionException("Target URL must not contain userinfo credentials.");
        }

        String rawHost = uri.getHost();
        if (rawHost == null || rawHost.isBlank()) {
            throw new InvalidExecutionException("Target URL does not contain a valid host.");
        }

        String host = rawHost;
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }

        if (host.isBlank() || host.startsWith("-") || DISALLOWED_HOST_CHARS.matcher(host).find()) {
            throw new InvalidExecutionException("Target host format is invalid.");
        }

        if (IP_RANGE_OCTET_PATTERN.matcher(host).matches() && host.contains(".")) {
            throw new InvalidExecutionException("IP ranges are not permitted for direct SQLmap execution.");
        }

        String path = uri.getPath();
        if (path != null && CIDR_PATH_PATTERN.matcher(path).matches()
                && (IPV4_LITERAL.matcher(host).matches() || host.contains(":"))) {
            throw new InvalidExecutionException("CIDR ranges are not permitted for direct SQLmap execution.");
        }

        if (uri.getRawFragment() != null) {
            throw new InvalidExecutionException("Target URL fragments are not supported for SQLmap scanning.");
        }

        return new ValidatedUrlComponents(host, uri.toASCIIString());
    }

    private static boolean hasUnsafeNonQueryChars(String trimmed) {
        int queryIdx = trimmed.indexOf('?');
        String beforeQuery = queryIdx >= 0 ? trimmed.substring(0, queryIdx) : trimmed;
        if (DISALLOWED_URL_CHARS.matcher(beforeQuery).find() || beforeQuery.contains("&")) {
            return true;
        }
        if (queryIdx >= 0) {
            String queryPart = trimmed.substring(queryIdx + 1);
            if (queryPart.contains("?") || Pattern.compile("[\\s\\p{Cntrl},;*`$<>{}|\\\\]").matcher(queryPart).find()) {
                return true;
            }
        }
        return false;
    }

    String resolveAndVerifyLocalAddress(String host) {
        InetAddress[] addresses;
        try {
            addresses = hostResolver.resolve(host);
        } catch (UnknownHostException ex) {
            throw new InvalidExecutionException("Unable to resolve target host '" + host + "'.");
        }

        if (addresses == null || addresses.length == 0) {
            throw new InvalidExecutionException("Target host '" + host + "' resolved to no IP addresses.");
        }

        for (InetAddress address : addresses) {
            if (!NmapTargetValidator.isAllowedLocalLabAddress(address)) {
                throw new InvalidExecutionException(
                        "Target destination rejected: '" + host + "' resolves to a non-local or disallowed IP address."
                );
            }
        }

        InetAddress preferred = Arrays.stream(addresses)
                .filter(Inet4Address.class::isInstance)
                .findFirst()
                .orElse(addresses[0]);

        String ip = preferred.getHostAddress();
        int zoneIndex = ip.indexOf('%');
        return zoneIndex >= 0 ? ip.substring(0, zoneIndex) : ip;
    }

    record ValidatedUrlComponents(String host, String normalizedUrl) {
    }
}
