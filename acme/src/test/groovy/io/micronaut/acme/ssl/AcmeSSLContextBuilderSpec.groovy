package io.micronaut.acme.ssl

import io.micronaut.acme.events.CertificateEvent
import io.micronaut.context.ApplicationContext
import io.micronaut.core.io.ResourceResolver
import io.micronaut.http.server.HttpServerConfiguration
import io.micronaut.http.ssl.ServerSslConfiguration
import io.micronaut.http.ssl.SslConfigurationException
import io.netty.handler.ssl.OpenSsl
import io.netty.util.ReferenceCounted
import org.shredzone.acme4j.Identifier
import org.shredzone.acme4j.challenge.TlsAlpn01Challenge
import org.shredzone.acme4j.util.CertificateUtils
import org.shredzone.acme4j.util.KeyPairUtils
import spock.lang.AutoCleanup
import spock.lang.Requires
import spock.lang.Specification

import javax.net.ssl.SSLException
import java.security.KeyPair
import java.security.cert.X509Certificate

class AcmeSSLContextBuilderSpec extends Specification {

    static final List<String> TLS12 = ["TLSv1.2"]
    static final List<String> TLS13 = ["TLSv1.3"]

    @AutoCleanup
    ApplicationContext context

    @AutoCleanup
    TestTlsServer server

    AcmeSSLContextBuilder builder

    void start(boolean openssl, Map<String, Object> properties = [:]) {
        context = ApplicationContext.run(["micronaut.server.ssl.enabled": true, "micronaut.ssl.prefer-openssl": openssl] + properties)
        builder = new AcmeSSLContextBuilder(ssl(), context.getBean(HttpServerConfiguration), context.getBean(ResourceResolver))
        server = new TestTlsServer(builder.build().get())
    }

    void cleanup() {
        builder?.close()
    }

    ServerSslConfiguration ssl() {
        context.getBean(ServerSslConfiguration)
    }

    static CertificateEvent certificate(boolean validation = false) {
        KeyPair keyPair = KeyPairUtils.createKeyPair(2048)
        new CertificateEvent(keyPair, validation, CertificateUtils.createTlsAlpn01Certificate(keyPair, Identifier.dns("localhost"), new byte[32]))
    }

    X509Certificate served(List<String> alpn = null) {
        def socket = TlsProbe.connect("127.0.0.1", server.port, TLS13, null, null, null, alpn)
        try {
            return (X509Certificate) socket.session.peerCertificates[0]
        } finally {
            socket.close()
        }
    }

    String request(List<String> protocols = TLS13, List<String> alpn = null) {
        try {
            return TlsProbe.request("127.0.0.1", server.port, protocols, null, alpn)
        } catch (IOException ignored) {
            return "failed"
        }
    }

    static List<Boolean> engines() {
        OpenSsl.isAvailable() ? [false, true] : [false]
    }

    def "an SSL configuration that fails for the first certificate fails the certificate setup"() {
        given:
        start(openssl, ["micronaut.server.ssl.trust-store.path": "classpath:missing.p12"])

        when:
        builder.onNewCertificate(certificate())

        then:
        def e = thrown(SslConfigurationException)
        e.message.contains("missing.p12")

        where:
        openssl << engines()
    }

    def "validation connections never reach the application, also with client authentication"() {
        given:
        start(openssl, ["micronaut.server.ssl.client-authentication": "need"])
        CertificateEvent issued = certificate()
        CertificateEvent validation = certificate(true)
        builder.onNewCertificate(issued)

        expect: "the issued certificate requires a client certificate"
        !request(TLS12).contains("200 OK")

        when: "a challenge starts"
        builder.onNewCertificate(validation)

        then: "the ACME server completes the handshake without a client certificate"
        served([TlsAlpn01Challenge.ACME_TLS_1_PROTOCOL]) == validation.cert

        and: "the connection is closed before any application data"
        request(TLS12, [TlsAlpn01Challenge.ACME_TLS_1_PROTOCOL]) in ["", "failed"]
        request(TLS12) in ["", "failed"]
        request(TLS13, ["http/1.1"]) in ["", "failed"]

        when: "the certificate is issued"
        CertificateEvent next = certificate()
        builder.onNewCertificate(next)

        then:
        served() == next.cert
        !request(TLS12).contains("200 OK")

        where:
        openssl << engines()
    }

    def "a new certificate whose context fails is retried after the configuration is fixed"() {
        given:
        start(openssl)
        CertificateEvent first = certificate()
        builder.onNewCertificate(first)

        expect:
        request().contains("200 OK")

        when: "the trust store becomes unreadable and a renewed certificate arrives"
        ssl().trustStore.path = "classpath:missing.p12"
        CertificateEvent second = certificate()
        builder.onNewCertificate(second)

        then: "the previous certificate is served"
        served() == first.cert

        when: "the configuration is fixed and refreshed"
        ssl().trustStore.path = null
        builder.invalidate()
        builder.build()

        then: "the renewed certificate is served"
        served() == second.cert

        where:
        openssl << engines()
    }

    def "a failed certificate after a challenge serves the previous certificate, not the validation certificate"() {
        given:
        start(openssl)
        CertificateEvent first = certificate()
        builder.onNewCertificate(first)
        builder.onNewCertificate(certificate(true))

        when:
        ssl().trustStore.path = "classpath:missing.p12"
        builder.onNewCertificate(certificate())

        then:
        served() == first.cert
        request().contains("200 OK")

        where:
        openssl << engines()
    }

    def "a refreshed configuration that cannot be applied fails and keeps the previous context"() {
        given:
        start(openssl)
        CertificateEvent first = certificate()
        builder.onNewCertificate(first)

        when:
        change(ssl())
        builder.invalidate()
        builder.build()

        then:
        thrown(SslConfigurationException)
        served() == first.cert
        request().contains("200 OK")

        where:
        [openssl, change] << [engines(), [
                { ServerSslConfiguration ssl -> ssl.trustStore.path = "classpath:missing.p12" },
                // the JDK engine only rejects an unsupported protocol when it creates an engine
                { ServerSslConfiguration ssl -> ssl.protocols = ["TLSv9"] as String[] },
        ]].combinations()
    }

    def "build applies a refreshed configuration only after a change"() {
        given:
        start(false)
        builder.onNewCertificate(certificate())
        def context = builder.@issuedContext

        when:
        builder.build()

        then:
        builder.@issuedContext.is(context)

        when:
        ssl().protocols = ["TLSv1.3"] as String[]
        builder.invalidate()
        builder.build()

        then:
        !builder.@issuedContext.is(context)
        request(TLS12) == "failed"
    }

    @Requires({ OpenSsl.isAvailable() })
    def "replaced OpenSSL contexts are released"() {
        given:
        start(true)
        builder.onNewCertificate(certificate())
        ReferenceCounted first = (ReferenceCounted) builder.@issuedContext

        when:
        builder.onNewCertificate(certificate(true))
        ReferenceCounted validation = (ReferenceCounted) builder.@validationContext
        builder.onNewCertificate(certificate())

        then:
        first.refCnt() == 0
        validation.refCnt() == 0

        when:
        ReferenceCounted current = (ReferenceCounted) builder.@issuedContext
        builder.close()

        then:
        current.refCnt() == 0
    }
}
