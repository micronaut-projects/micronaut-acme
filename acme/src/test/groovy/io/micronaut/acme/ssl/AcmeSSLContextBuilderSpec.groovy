package io.micronaut.acme.ssl

import io.micronaut.acme.events.CertificateEvent
import io.micronaut.context.ApplicationContext
import io.micronaut.core.io.ResourceResolver
import io.micronaut.http.server.HttpServerConfiguration
import io.micronaut.http.ssl.ServerSslConfiguration
import io.micronaut.http.ssl.SslConfigurationException
import io.netty.buffer.ByteBufAllocator
import org.shredzone.acme4j.Identifier
import org.shredzone.acme4j.util.CertificateUtils
import org.shredzone.acme4j.util.KeyPairUtils
import spock.lang.AutoCleanup
import spock.lang.Specification

import java.security.KeyPair

class AcmeSSLContextBuilderSpec extends Specification {

    @AutoCleanup
    ApplicationContext context = ApplicationContext.run(["micronaut.server.ssl.enabled": true])

    AcmeSSLContextBuilder builder() {
        new AcmeSSLContextBuilder(context.getBean(ServerSslConfiguration), context.getBean(HttpServerConfiguration), context.getBean(ResourceResolver))
    }

    static CertificateEvent certificate() {
        KeyPair keyPair = KeyPairUtils.createKeyPair(2048)
        new CertificateEvent(keyPair, false, CertificateUtils.createTlsAlpn01Certificate(keyPair, Identifier.dns("localhost"), new byte[32]))
    }

    void missingTrustStore() {
        context.getBean(ServerSslConfiguration).trustStore.path = "classpath:missing.p12"
    }

    def "an SSL configuration that fails for the first certificate fails the certificate setup"() {
        given:
        missingTrustStore()
        AcmeSSLContextBuilder builder = builder()

        when:
        builder.onNewCertificate(certificate())

        then:
        def e = thrown(SslConfigurationException)
        e.message.contains("missing.p12")
    }

    def "a configuration that fails later keeps the previous context"() {
        given:
        AcmeSSLContextBuilder builder = builder()
        builder.onNewCertificate(certificate())

        when: "the trust store becomes unreadable"
        missingTrustStore()
        def sslContext = builder.build().get()

        then: "the server keeps serving the certificate"
        sslContext.newEngine(ByteBufAllocator.DEFAULT) != null

        when: "a new certificate arrives"
        builder.onNewCertificate(certificate())

        then: "the error is logged and the previous certificate is still served"
        noExceptionThrown()
        builder.build().get().newEngine(ByteBufAllocator.DEFAULT) != null
    }
}
