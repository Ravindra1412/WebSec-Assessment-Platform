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
 * Enforces safety rules for direct Nmap execution:
 * - Assessment tool must be NMAP
 * - Target environment must be LOCAL_LAB
 * - Explicit authorization declarations on target, assessment, and execution request
 * - Single HTTP/HTTPS host only (no CIDR ranges, wildcards, multiple hosts, or shell characters)
 * - DNS resolution check rejecting public, link-local, any-local, and multicast addresses
 */
@Component
public class NmapTargetValidator {

    @FunctionalInterface
    public interface HostResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    public record ValidatedNmapTarget(String host, String resolvedIp) {
    }

    private static final Pattern UNSAFE_CHARS = Pattern.compile("[\\s,;*?&|`$<>\\\\]");
    private static final Pattern CIDR_PATH_PATTERN = Pattern.compile("^/\\d{1,3}$");
    private static final Pattern IP_RANGE_OCTET_PATTERN = Pattern.compile(".*\\d+-\\d+.*");
    private static final Pattern IPV4_LITERAL = Pattern.compile(
            "^(\\d{1,3}\\.){3}\\d{1,3}$"
    );

    private final HostResolver hostResolver;

    @Autowired
    public NmapTargetValidator() {
        this(InetAddress::getAllByName);
    }

    public NmapTargetValidator(HostResolver hostResolver) {
        this.hostResolver = hostResolver;
    }

    /**
     * Validates assessment eligibility, authorization declarations, target URL format, and resolved local IP.
     */
    public ValidatedNmapTarget validateForExecution(Assessment assessment, Boolean executionAuthorizationConfirmed) {
        if (assessment == null) {
            throw new InvalidExecutionException("Assessment must not be null.");
        }
        if (assessment.getAssessmentTool() != AssessmentTool.NMAP) {
            throw new InvalidExecutionException(
                    "Direct Nmap execution is only permitted for assessments configured with the Nmap tool."
            );
        }
        if (!Boolean.TRUE.equals(executionAuthorizationConfirmed)) {
            throw new InvalidExecutionException(
                    "Explicit authorization confirmation is required before running Nmap."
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
                    "Direct Nmap execution is restricted to Local Lab targets. Public, Staging, and Production targets are blocked."
            );
        }
        if (!Boolean.TRUE.equals(target.getAuthorizationConfirmed())) {
            throw new InvalidExecutionException(
                    "Target authorization declaration must be confirmed before execution."
            );
        }

        String host = extractAndValidateSingleHost(target.getTargetUrl());
        String resolvedIp = resolveAndVerifyLocalAddress(host);
        return new ValidatedNmapTarget(host, resolvedIp);
    }

    /**
     * Re-resolves and verifies the target immediately prior to launching the OS process
     * to guard against DNS rebinding or configuration changes between submission and execution.
     */
    public ValidatedNmapTarget revalidateBeforeLaunch(Assessment assessment) {
        return validateForExecution(assessment, Boolean.TRUE);
    }

    String extractAndValidateSingleHost(String targetUrl) {
        if (targetUrl == null || targetUrl.isBlank()) {
            throw new InvalidExecutionException("Target URL cannot be empty.");
        }
        String trimmed = targetUrl.trim();
        if (UNSAFE_CHARS.matcher(trimmed).find()) {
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

        if (host.isBlank() || host.startsWith("-") || UNSAFE_CHARS.matcher(host).find()) {
            throw new InvalidExecutionException("Target host format is invalid.");
        }

        if (IP_RANGE_OCTET_PATTERN.matcher(host).matches() && host.contains(".")) {
            throw new InvalidExecutionException("IP ranges are not permitted for direct Nmap execution.");
        }

        String path = uri.getPath();
        if (path != null && CIDR_PATH_PATTERN.matcher(path).matches()
                && (IPV4_LITERAL.matcher(host).matches() || host.contains(":"))) {
            throw new InvalidExecutionException("CIDR ranges are not permitted for direct Nmap execution.");
        }

        return host;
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
            if (!isAllowedLocalLabAddress(address)) {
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

    static boolean isAllowedLocalLabAddress(InetAddress address) {
        if (address == null) {
            return false;
        }
        if (address.isAnyLocalAddress() || address.isLinkLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        if (address.isLoopbackAddress() || address.isSiteLocalAddress()) {
            return true;
        }
        return isIpv6UniqueLocalAddress(address);
    }

    private static boolean isIpv6UniqueLocalAddress(InetAddress address) {
        byte[] bytes = address.getAddress();
        return bytes.length == 16 && (bytes[0] & 0xfe) == 0xfc;
    }
}
