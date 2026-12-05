package io.micronaut.acme.challenges

/**
 * The TLS-ALPN-01 challenge only offers {@code acme-tls/1}, also when the server SSL configuration
 * offers HTTP/2 and restricts the protocols.
 */
class AcmeCertRefresherTaskTlsApln01ChallengeHttp2Spec extends AcmeCertRefresherTaskTlsApln01ChallengeSpec {
    Map<String, Object> getConfiguration() {
        super.getConfiguration() << [
                "micronaut.server.http-version" : "2.0",
                "micronaut.server.ssl.protocols": ["TLSv1.3"],
        ]
    }
}
