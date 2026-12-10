package com.websec.platform.service;

import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentMode;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.EnvironmentType;
import com.websec.platform.entity.Target;
import com.websec.platform.exception.InvalidExecutionException;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NmapTargetValidatorTest {

    private Assessment buildAssessment(
            AssessmentTool tool,
            EnvironmentType environment,
            String url,
            boolean targetAuthorized,
            boolean assessmentAuthorized
    ) {
        Target target = new Target();
        target.setId(1L);
        target.setTargetName("Lab Target");
        target.setTargetUrl(url);
        target.setEnvironmentType(environment);
        target.setAuthorizationConfirmed(targetAuthorized);

        Assessment assessment = new Assessment();
        assessment.setId(10L);
        assessment.setAssessmentName("Nmap Check");
        assessment.setAssessmentTool(tool);
        assessment.setAssessmentMode(AssessmentMode.DIRECT_EXECUTION);
        assessment.setTarget(target);
        assessment.setAuthorizationConfirmed(assessmentAuthorized);
        return assessment;
    }

    @Test
    void allowsValidLocalLabLoopbackAndPrivateIps() throws Exception {
        NmapTargetValidator validator = new NmapTargetValidator(host -> switch (host) {
            case "localhost" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1}),
                    InetAddress.getByAddress(host, new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
            };
            case "192.168.56.10" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{(byte) 192, (byte) 168, 56, 10})
            };
            default -> throw new UnknownHostException(host);
        });

        NmapTargetValidator.ValidatedNmapTarget localhostResult = validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://localhost:8080/dvwa", true, true),
                true
        );
        assertThat(localhostResult.host()).isEqualTo("localhost");
        assertThat(localhostResult.resolvedIp()).isEqualTo("127.0.0.1");

        NmapTargetValidator.ValidatedNmapTarget privateResult = validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "https://192.168.56.10:8443", true, true),
                true
        );
        assertThat(privateResult.host()).isEqualTo("192.168.56.10");
        assertThat(privateResult.resolvedIp()).isEqualTo("192.168.56.10");
    }

    @Test
    void rejectsNonNmapToolAndNonLocalLabEnvironments() {
        NmapTargetValidator validator = new NmapTargetValidator();

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.BURP_SUITE, EnvironmentType.LOCAL_LAB, "http://127.0.0.1:8080", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Nmap tool");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.STAGING, "http://127.0.0.1:8080", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Local Lab");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.PRODUCTION, "http://127.0.0.1:8080", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Local Lab");
    }

    @Test
    void rejectsMissingAuthorizationConfirmation() {
        NmapTargetValidator validator = new NmapTargetValidator();

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1:8080", true, true),
                false
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Explicit authorization confirmation");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1:8080", false, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Target authorization");
    }

    @Test
    void rejectsPublicIpPublicHostnameMixedDnsAndUnsafeDestinations() {
        NmapTargetValidator validator = new NmapTargetValidator(host -> switch (host) {
            case "8.8.8.8" -> new InetAddress[]{InetAddress.getByAddress(host, new byte[]{8, 8, 8, 8})};
            case "public.example.com" -> new InetAddress[]{InetAddress.getByAddress(host, new byte[]{93, (byte) 184, (byte) 216, 34})};
            case "dual-home.local" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1}),
                    InetAddress.getByAddress(host, new byte[]{1, 1, 1, 1})
            };
            case "169.254.169.254" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{(byte) 169, (byte) 254, (byte) 169, (byte) 254})
            };
            default -> new InetAddress[]{InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1})};
        });

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://8.8.8.8", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "https://public.example.com", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://dual-home.local", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://169.254.169.254", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://192.168.1.0/24", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("CIDR");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1 192.168.1.1", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class);

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "ftp://127.0.0.1", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("http or https");
    }
}
