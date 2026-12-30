package io.micronaut.acme

import io.micronaut.context.ApplicationContext
import io.micronaut.core.io.socket.SocketUtils
import io.micronaut.http.client.HttpClient
import io.micronaut.runtime.server.EmbeddedServer
import org.shredzone.acme4j.Account
import org.shredzone.acme4j.AccountBuilder
import org.shredzone.acme4j.Session
import org.shredzone.acme4j.Status
import org.shredzone.acme4j.util.KeyPairUtils
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import org.testcontainers.Testcontainers
import org.testcontainers.containers.GenericContainer
import org.testcontainers.containers.wait.strategy.HostPortWaitStrategy
import org.testcontainers.containers.wait.strategy.LogMessageWaitStrategy
import org.testcontainers.containers.wait.strategy.WaitAllStrategy
import org.testcontainers.utility.MountableFile
import spock.lang.AutoCleanup
import spock.lang.Shared
import spock.lang.Specification

import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Duration

abstract class AcmeBaseSpec extends Specification {
    private static final Logger log = LoggerFactory.getLogger(AcmeBaseSpec.class)

    // Must be this since the docker container can only call the host if its set to this value. See here https://www.testcontainers.org/features/networking#exposing-host-ports-to-the-container
    public static final String EXPECTED_ACME_DOMAIN = "host.testcontainers.internal"
    public static final String EXPECTED_DOMAIN = "localhost"
    public static final int EXPECTED_PORT = 8443
    @Shared
    GenericContainer certServerContainer

    @Shared
    @AutoCleanup
    EmbeddedServer embeddedServer

    @Shared
    @AutoCleanup
    HttpClient client

    @Shared
    @AutoCleanup("deleteDir")
    File certFolder

    @Shared
    String accountKey

    @Shared
    String domainKey

    @Shared
    String acmeServerUrl

    @Shared
    int expectedHttpPort

    @Shared
    int expectedSecurePort

    @Shared
    int expectedPebbleServerPort

    def setupSpec() {
        expectedHttpPort = SocketUtils.findAvailableTcpPort()
        expectedSecurePort = SocketUtils.findAvailableTcpPort()
        expectedPebbleServerPort = SocketUtils.findAvailableTcpPort()

        certServerContainer = startPebbleContainer(expectedHttpPort, expectedSecurePort, expectedPebbleServerPort, getPebbleEnv())

        KeyPair keyPair = getAccountKeypair()
        getDomainKeypair()

        acmeServerUrl = "https://${certServerContainer.getHost()}:${certServerContainer.getMappedPort(expectedPebbleServerPort)}/dir"
        // Create an account with the acme server
        Session session = new Session(acmeServerUrl)
        SSLContext.setDefault(trustAllSslContext())
        Account createNewAccount = new AccountBuilder()
                .agreeToTermsOfService()
                .addEmail("test@micronaut.io")
                .useKeyPair(keyPair)
                .create(session)
        assert createNewAccount.status == Status.VALID

        embeddedServer = ApplicationContext.run(EmbeddedServer,
                                                getConfiguration(),
                                                "test")

        client = embeddedServer.getApplicationContext().createBean(HttpClient, embeddedServer.getURL())
    }

    static GenericContainer startPebbleContainer(int expectedHttpPort, int expectedSecurePort, int expectedPebbleServerPort, Map<String, String> pebbleEnvConfig) {
        Testcontainers.exposeHostPorts(expectedHttpPort, expectedSecurePort)

        def file = File.createTempFile("pebble", "config")
        file.write """{
          "pebble": {
            "listenAddress": "0.0.0.0:${expectedPebbleServerPort}",
            "certificate": "test/certs/localhost/cert.pem",
            "privateKey": "test/certs/localhost/key.pem",
            "httpPort": $expectedHttpPort,
            "tlsPort": $expectedSecurePort
          }
        }"""

        log.info("Expected micronaut ports - http : {}, secure : {} ", expectedHttpPort, expectedSecurePort)
        log.info("Expected pebble config : {}", file.text)

        GenericContainer certServerContainer = new GenericContainer(org.testcontainers.utility.DockerImageName.parse("ghcr.io/letsencrypt/pebble:latest"))
                .withCopyFileToContainer(MountableFile.forHostPath(file.toPath()), "/test/my-config.json")
                .withCommand("-config", "/test/my-config.json")
                .withEnv(pebbleEnvConfig)
                .withExposedPorts(expectedPebbleServerPort)
                .withLogConsumer(outputFrame -> log.info("PEBBLE: {}", outputFrame.getUtf8String().trim()))
                .waitingFor(new WaitAllStrategy().withStrategy(new LogMessageWaitStrategy().withRegEx(".*ACME directory available.*"))
                        .withStrategy(new HostPortWaitStrategy())
                        .withStartupTimeout(Duration.ofMinutes(2)));
        certServerContainer.start()
        Thread.sleep(1000)
        return certServerContainer
    }

    KeyPair getDomainKeypair() {
        // Create a new keys to use for the domain
        KeyPair domainKeyPair = KeyPairUtils.createKeyPair(2048)
        StringWriter domainKeyWriter = new StringWriter()
        KeyPairUtils.writeKeyPair(domainKeyPair, domainKeyWriter)
        domainKey = domainKeyWriter.toString()
        domainKeyPair
    }

    KeyPair getAccountKeypair() {
        // Create a new keys to register the account with
        KeyPair keyPair = KeyPairUtils.createKeyPair(2048)
        StringWriter accountKeyWriter = new StringWriter()
        KeyPairUtils.writeKeyPair(keyPair, accountKeyWriter)
        accountKey = accountKeyWriter.toString()
        keyPair
    }

    Map<String, String> getPebbleEnv() {
        return [
            "PEBBLE_VA_ALWAYS_VALID": "1"
        ]
    }

    Map<String, Object> getConfiguration() {
        certFolder = File.createTempDir()
        [
            "micronaut.server.ssl.enabled": true,
            "micronaut.server.ssl.port"   : expectedSecurePort,
            "micronaut.server.host"       : EXPECTED_DOMAIN,
            // Pebble calls the server, bound to a loopback address, by this name
            "micronaut.server.allowed-hosts-on-loopback": [EXPECTED_ACME_DOMAIN],
            "micronaut.http.client.ssl.insecure-trust-all-certificates": true,
            "acme.tosAgree"               : true,
            "acme.cert-location"          : certFolder.toString(),
            "acme.domain-key"             : domainKey,
            "acme.account-key"            : accountKey,
            'acme.acme-server'            : acmeServerUrl,
            'acme.enabled'                : true,
            'acme.order.pause'            : "1s",
            'acme.auth.pause'             : "1s"
        ] as Map<String, Object>
    }

    static SSLContext trustAllSslContext() {
        TrustManager[] trustAll = [
                new X509TrustManager() {
                    @Override
                    void checkClientTrusted(X509Certificate[] chain, String authType) {}

                    @Override
                    void checkServerTrusted(X509Certificate[] chain, String authType) {}

                    @Override
                    X509Certificate[] getAcceptedIssuers() {
                        return new X509Certificate[0]
                    }
                }
        ]

        SSLContext ctx = SSLContext.getInstance("TLS")
        ctx.init(null, trustAll, new SecureRandom())
        return ctx
    }

}
