package io.micronaut.acme.challenges

import io.micronaut.acme.AcmeBaseSpec
import io.micronaut.acme.ssl.TlsProbe
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.shredzone.acme4j.util.KeyPairUtils
import spock.lang.Shared
import spock.lang.Stepwise
import spock.util.concurrent.PollingConditions

import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant

/**
 * The TLS-ALPN-01 challenge succeeds when the server requires client certificates, which the ACME
 * server does not present; over TLSv1.2 the handshake would fail before the validation completes.
 * The issued certificate then requires a client certificate from the configured trust store.
 */
@Stepwise
class AcmeCertRefresherTaskTlsApln01ChallengeClientAuthSpec extends AcmeBaseSpec {

    static final char[] PASSWORD = "secret".toCharArray()

    @Shared
    KeyManager[] clientKeyManagers

    Map<String, Object> getConfiguration() {
        KeyPair clientKeyPair = KeyPairUtils.createKeyPair(2048)
        X509Certificate clientCertificate = selfSigned(clientKeyPair, "CN=client")
        KeyStore clientStore = KeyStore.getInstance("PKCS12")
        clientStore.load(null, null)
        clientStore.setKeyEntry("client", clientKeyPair.private, PASSWORD, [clientCertificate] as X509Certificate[])
        KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.defaultAlgorithm)
        keyManagerFactory.init(clientStore, PASSWORD)
        clientKeyManagers = keyManagerFactory.keyManagers

        KeyStore trustStore = KeyStore.getInstance("PKCS12")
        trustStore.load(null, null)
        trustStore.setCertificateEntry("client", clientCertificate)
        File trustStoreFile = File.createTempFile("trust", ".p12")
        trustStoreFile.deleteOnExit()
        trustStoreFile.withOutputStream { trustStore.store(it, PASSWORD) }

        super.getConfiguration() << [
                "acme.domains"                             : EXPECTED_ACME_DOMAIN,
                "acme.challenge-type"                      : "tls",
                "micronaut.server.ssl.protocols"           : ["TLSv1.2"],
                "micronaut.server.ssl.client-authentication": "need",
                "micronaut.server.ssl.trust-store.path"    : "file:" + trustStoreFile.absolutePath,
                "micronaut.server.ssl.trust-store.password": "secret",
                "micronaut.server.ssl.trust-store.type"    : "PKCS12",
        ]
    }

    static X509Certificate selfSigned(KeyPair keyPair, String subject) {
        X500Name name = new X500Name(subject)
        def builder = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(System.nanoTime()), Date.from(Instant.now() - Duration.ofDays(1)),
                Date.from(Instant.now() + Duration.ofDays(1)), name, keyPair.public)
        new JcaX509CertificateConverter().getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)))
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

    def "a client with a trusted certificate gets the issued certificate"() {
        expect:
        new PollingConditions(timeout: 30).eventually {
            def socket = TlsProbe.connect(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.2"], null, null, clientKeyManagers, null)
            try {
                ((X509Certificate) socket.session.peerCertificates[0]).issuerX500Principal.name.contains("Pebble Intermediate CA")
            } finally {
                socket.close()
            }
        }
        TlsProbe.request(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.2"], clientKeyManagers).startsWith("HTTP/1.1")
    }

    def "a client without a certificate is rejected"() {
        when:
        TlsProbe.request(EXPECTED_DOMAIN, expectedSecurePort, ["TLSv1.2"])

        then:
        thrown(IOException)
    }
}
