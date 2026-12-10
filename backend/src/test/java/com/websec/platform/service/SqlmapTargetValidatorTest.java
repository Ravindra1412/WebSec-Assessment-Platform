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

class SqlmapTargetValidatorTest {

    private Assessment buildAssessment(
            AssessmentTool tool,
            EnvironmentType environment,
            String url,
            boolean targetAuthorized,
            boolean assessmentAuthorized
    ) {
        Target target = new Target();
        target.setId(1L);
        target.setTargetName("Lab SQLmap Target");
        target.setTargetUrl(url);
        target.setEnvironmentType(environment);
        target.setAuthorizationConfirmed(targetAuthorized);

        Assessment assessment = new Assessment();
        assessment.setId(20L);
        assessment.setAssessmentName("SQLmap Baseline Check");
        assessment.setAssessmentTool(tool);
        assessment.setAssessmentMode(AssessmentMode.DIRECT_EXECUTION);
        assessment.setTarget(target);
        assessment.setAuthorizationConfirmed(assessmentAuthorized);
        return assessment;
    }

    @Test
    void allowsValidLocalLabHttpUrlsIncludingQueryParameters() throws Exception {
        SqlmapTargetValidator validator = new SqlmapTargetValidator(host -> switch (host) {
            case "localhost" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1}),
                    InetAddress.getByAddress(host, new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
            };
            case "127.0.0.1" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{127, 0, 0, 1})
            };
            case "192.168.56.10" -> new InetAddress[]{
                    InetAddress.getByAddress(host, new byte[]{(byte) 192, (byte) 168, 56, 10})
            };
            default -> throw new UnknownHostException(host);
        });

        SqlmapTargetValidator.ValidatedSqlmapTarget res1 = validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB,
                        "http://localhost:8080/rest/products/search?q=apple&limit=5", true, true),
                true
        );
        assertThat(res1.host()).isEqualTo("localhost");
        assertThat(res1.resolvedIp()).isEqualTo("127.0.0.1");
        assertThat(res1.sanitizedUrl()).isEqualTo("http://localhost:8080/rest/products/search?q=apple&limit=5");

        SqlmapTargetValidator.ValidatedSqlmapTarget res2 = validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB,
                        "http://192.168.56.10:3000/item?id=1", true, true),
                true
        );
        assertThat(res2.host()).isEqualTo("192.168.56.10");
        assertThat(res2.resolvedIp()).isEqualTo("192.168.56.10");
    }

    @Test
    void rejectsWrongToolNonLocalLabAndMissingAuthorization() {
        SqlmapTargetValidator validator = new SqlmapTargetValidator();

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.NMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1:8080", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("SQLmap tool");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.STAGING, "http://127.0.0.1:8080", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Local Lab");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.PRODUCTION, "http://127.0.0.1:8080", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Local Lab");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1:8080", true, true),
                false
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Explicit authorization confirmation");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1:8080", false, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("Target authorization");
    }

    @Test
    void rejectsPublicHostsMixedDnsMetadataIpsCidrWildcardsAndShellChars() {
        SqlmapTargetValidator validator = new SqlmapTargetValidator(host -> switch (host) {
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
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://8.8.8.8/test?id=1", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "https://public.example.com/?id=1", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://dual-home.local/?id=1", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://169.254.169.254/latest/meta-data/", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("non-local");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://192.168.1.0/24", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("CIDR");

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1/*.php", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class);

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://127.0.0.1/page?id=1;whoami", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class);

        assertThatThrownBy(() -> validator.validateForExecution(
                buildAssessment(AssessmentTool.SQLMAP, EnvironmentType.LOCAL_LAB, "http://user:pass@127.0.0.1:8080/", true, true),
                true
        )).isInstanceOf(InvalidExecutionException.class)
                .hasMessageContaining("userinfo");
    }
}
