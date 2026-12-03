package io.micronaut.acme.ssl

import io.micronaut.acme.AcmeBaseSpec
import io.netty.handler.ssl.OpenSsl
import spock.lang.IgnoreIf
import spock.lang.Stepwise
import spock.util.concurrent.PollingConditions

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSession
import java.security.cert.X509Certificate

/**
 * The configured key exchange groups apply to the context serving the ACME certificate. Key
 * exchange groups are configurable from Micronaut Core 5.3, and the probing client needs a JDK
 * that supports the post-quantum hybrid group.
 */
@Stepwise
abstract class AcmeKeyExchangeGroupsSpec extends AcmeBaseSpec {

    static final String PQC_GROUP = "X25519MLKEM768"
    static final String REASON = "Needs key exchange group support in Micronaut Core, X25519MLKEM768 in the JDK, and the engine under test"

    static boolean supported() {
        try {
            Class.forName("io.micronaut.http.ssl.KeyExchangeGroups")
            def parameters = SSLContext.getDefault().supportedSSLParameters
            return parameters.respondsTo("getNamedGroups") && parameters.namedGroups.any { it.equalsIgnoreCase(PQC_GROUP) }
        } catch (ClassNotFoundException ignored) {
            return false
        }
    }

    abstract boolean openssl()

    static boolean supported(boolean openssl) {
        supported() && (!openssl || OpenSsl.isAvailable())
    }

    Map<String, Object> getConfiguration() {
        super.getConfiguration() << [
                "acme.domains"                           : EXPECTED_DOMAIN,
                "micronaut.ssl.prefer-openssl"           : openssl(),
                "micronaut.server.ssl.protocols"         : ["TLSv1.3"],
                "micronaut.server.ssl.key-exchange-groups": [PQC_GROUP],
        ]
    }

    def "a post-quantum client gets the ACME certificate"() {
        expect:
        new PollingConditions(timeout: 30).eventually {
            SSLSession session = TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.3"], null, [PQC_GROUP])
            ((X509Certificate) session.peerCertificates[0]).issuerX500Principal.name.contains("Pebble Intermediate CA")
        }
    }

    def "a classical-only client is rejected"() {
        when:
        TlsProbe.handshake(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.3"], null, ["x25519", "secp256r1", "secp384r1"])

        then:
        thrown(SSLException)
    }

    @IgnoreIf(reason = REASON, value = { !AcmeKeyExchangeGroupsSpec.supported(false) })
    static class Jdk extends AcmeKeyExchangeGroupsSpec {
        @Override
        boolean openssl() {
            false
        }
    }

    @IgnoreIf(reason = REASON, value = { !AcmeKeyExchangeGroupsSpec.supported(true) })
    static class OpenSslEngine extends AcmeKeyExchangeGroupsSpec {
        @Override
        boolean openssl() {
            true
        }
    }
}
