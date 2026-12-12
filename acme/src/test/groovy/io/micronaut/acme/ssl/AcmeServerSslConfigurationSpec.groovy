package io.micronaut.acme.ssl

import io.micronaut.acme.AcmeBaseSpec
import io.micronaut.context.ApplicationContext
import io.micronaut.runtime.context.scope.refresh.RefreshEvent
import spock.lang.Shared
import spock.lang.Stepwise
import spock.util.concurrent.PollingConditions

import javax.net.ssl.SSLException
import javax.net.ssl.SSLSession
import java.security.cert.X509Certificate

/**
 * The server SSL configuration applies to the context serving the ACME certificate, also after a
 * configuration refresh. This uses the JDK engine: BoringSSL does not restrict the TLSv1.3 cipher suites.
 */
@Stepwise
class AcmeServerSslConfigurationSpec extends AcmeBaseSpec {

    static final String TLS13_CIPHER = "TLS_AES_256_GCM_SHA384"
    static final String OTHER_TLS13_CIPHER = "TLS_AES_128_GCM_SHA256"
    static final String TLS12_CIPHER = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"

    @Shared
    Map<String, Object> config

    Map<String, Object> getConfiguration() {
        config = super.getConfiguration() << [
                "acme.domains"                 : EXPECTED_DOMAIN,
                "micronaut.ssl.prefer-openssl" : false,
                "micronaut.server.ssl.protocols": ["TLSv1.3"],
                // a TLSv1.2 suite too, so that only the protocol restriction rejects a TLSv1.2 client
                "micronaut.server.ssl.ciphers"  : [TLS13_CIPHER, TLS12_CIPHER],
        ]
        return config
    }

    static boolean fromPebble(SSLSession session) {
        ((X509Certificate) session.peerCertificates[0]).issuerX500Principal.name.contains("Pebble Intermediate CA")
    }

    def "the ACME certificate is served with the configured protocol and cipher"() {
        expect:
        new PollingConditions(timeout: 30).eventually {
            SSLSession session = TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.3"])
            fromPebble(session)
            session.protocol == "TLSv1.3"
            session.cipherSuite == TLS13_CIPHER
        }
    }

    def "a client without the configured protocol is rejected"() {
        when:
        TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.2"], [TLS12_CIPHER])

        then:
        thrown(SSLException)
    }

    def "a client without the configured cipher is rejected"() {
        when:
        TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.3"], [OTHER_TLS13_CIPHER])

        then:
        thrown(SSLException)
    }

    def "a refreshed configuration applies to the ACME certificate"() {
        given:
        ApplicationContext context = embeddedServer.applicationContext
        config["micronaut.server.ssl.protocols"] = ["TLSv1.2", "TLSv1.3"]

        when:
        context.publishEvent(new RefreshEvent(context.environment.refreshAndDiff()))
        SSLSession session = TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.2"], [TLS12_CIPHER])

        then:
        session.protocol == "TLSv1.2"
        fromPebble(session)
    }
}
