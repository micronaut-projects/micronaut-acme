package io.micronaut.acme.ssl

import io.micronaut.acme.AcmeBaseSpec
import spock.lang.Stepwise
import spock.util.concurrent.PollingConditions

import javax.net.ssl.SSLException
import javax.net.ssl.SSLSession
import java.security.cert.X509Certificate

/**
 * The server SSL configuration applies to the context serving the ACME certificate.
 */
@Stepwise
class AcmeServerSslConfigurationSpec extends AcmeBaseSpec {

    static final String CIPHER = "TLS_AES_256_GCM_SHA384"
    static final String OTHER_CIPHER = "TLS_AES_128_GCM_SHA256"

    Map<String, Object> getConfiguration() {
        super.getConfiguration() << [
                "acme.domains"                 : EXPECTED_DOMAIN,
                "micronaut.server.ssl.protocols": ["TLSv1.3"],
                "micronaut.server.ssl.ciphers"  : [CIPHER],
        ]
    }

    def "the ACME certificate is served with the configured protocol and cipher"() {
        expect:
        new PollingConditions(timeout: 30).eventually {
            SSLSession session = TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.3"])
            ((X509Certificate) session.peerCertificates[0]).issuerX500Principal.name.contains("Pebble Intermediate CA")
            session.protocol == "TLSv1.3"
            session.cipherSuite == CIPHER
        }
    }

    def "a client without the configured protocol is rejected"() {
        when:
        TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.2"])

        then:
        thrown(SSLException)
    }

    def "a client without the configured cipher is rejected"() {
        when:
        TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.3"], [OTHER_CIPHER])

        then:
        thrown(SSLException)
    }
}
