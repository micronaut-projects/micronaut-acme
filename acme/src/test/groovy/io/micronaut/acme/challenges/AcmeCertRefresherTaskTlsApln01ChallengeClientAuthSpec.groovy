package io.micronaut.acme.challenges

import io.micronaut.acme.AcmeBaseSpec
import spock.util.concurrent.PollingConditions

/**
 * The TLS-ALPN-01 challenge succeeds when the server requires client certificates, which the ACME
 * server does not present. Over TLSv1.2 the handshake fails before the validation completes.
 */
class AcmeCertRefresherTaskTlsApln01ChallengeClientAuthSpec extends AcmeBaseSpec {
    Map<String, Object> getConfiguration() {
        super.getConfiguration() << [
                "acme.domains"                             : EXPECTED_ACME_DOMAIN,
                "acme.challenge-type"                      : "tls",
                "micronaut.server.ssl.protocols"           : ["TLSv1.2"],
                "micronaut.server.ssl.client-authentication": "need",
        ]
    }

    @Override
    Map<String, String> getPebbleEnv() {
        return [
                "PEBBLE_VA_ALWAYS_VALID": "0"
        ]
    }

    def "the certificate is issued"() {
        expect:
        new PollingConditions(timeout: 30).eventually {
            certFolder.list().contains("domain.crt")
        }
    }
}
