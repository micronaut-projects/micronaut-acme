/*
 * Copyright 2017-2020 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.acme.ssl;

import io.micronaut.acme.events.CertificateEvent;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.core.io.ResourceResolver;
import io.micronaut.http.HttpVersion;
import io.micronaut.http.netty.NettyTlsUtils;
import io.micronaut.http.server.HttpServerConfiguration;
import io.micronaut.http.server.netty.ssl.AbstractServerSslBuilder;
import io.micronaut.http.server.netty.ssl.CertificateProvidedSslBuilder;
import io.micronaut.http.server.netty.ssl.ServerSslBuilder;
import io.micronaut.http.ssl.ServerSslConfiguration;
import io.micronaut.http.ssl.SslConfiguration;
import io.micronaut.http.ssl.SslConfigurationException;
import io.micronaut.runtime.event.annotation.EventListener;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.shredzone.acme4j.challenge.TlsAlpn01Challenge;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManagerFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Optional;

/**
 * The Netty implementation of {@link ServerSslBuilder} that generates an {@link SslContext} to create a server handler
 * with to SSL support via a temporary self signed certificate that will be replaced by an ACME certificate once acquired.
 * <p>
 * The contexts are built by the server's standard SSL builder from the ACME key material, so the
 * {@link ServerSslConfiguration} (protocols, ciphers, client authentication, trust store, SSL provider
 * and, where supported, key exchange groups) applies to them as it does without ACME. A configuration
 * refresh rebuilds the context from the last certificate. The TLS-ALPN-01 validation context only
 * offers {@code acme-tls/1} and does not request client certificates, which the ACME server does not send.
 */
@Singleton
@Replaces(CertificateProvidedSslBuilder.class)
public class AcmeSSLContextBuilder implements ServerSslBuilder {

    private static final Logger LOG = LoggerFactory.getLogger(AcmeSSLContextBuilder.class);
    private static final char[] KEY_PASSWORD = "acme".toCharArray();
    private static final String KEY_ALIAS = "acme";

    private final DelegatedSslContext delegatedSslContext = new DelegatedSslContext(null);
    private final ServerSslConfiguration ssl;
    private final ResourceResolver resourceResolver;
    private final HttpServerConfiguration httpServerConfiguration;
    @Nullable
    private CertificateEvent lastCertificate;

    /**
     * @param ssl The SSL configuration
     * @deprecated Use {@link #AcmeSSLContextBuilder(ServerSslConfiguration, HttpServerConfiguration, ResourceResolver)}
     */
    @Deprecated(forRemoval = true, since = "6.2.0")
    public AcmeSSLContextBuilder(ServerSslConfiguration ssl) {
        this(ssl, new HttpServerConfiguration(), new ResourceResolver());
    }

    /**
     * @param ssl                     The SSL configuration
     * @param httpServerConfiguration The HTTP server configuration
     * @param resourceResolver        The resource resolver to load the configured trust store with
     * @since 6.2.0
     */
    @Inject
    public AcmeSSLContextBuilder(ServerSslConfiguration ssl,
                                 HttpServerConfiguration httpServerConfiguration,
                                 ResourceResolver resourceResolver) {
        this.ssl = ssl;
        this.httpServerConfiguration = httpServerConfiguration;
        this.resourceResolver = resourceResolver;
    }

    /**
     * Listens for CertificateEvent containing the ACME certificate and replaces the {@link SslContext} to now use that certificate.
     *
     * @param certificateEvent {@link CertificateEvent}
     */
    @EventListener
    synchronized void onNewCertificate(CertificateEvent certificateEvent) {
        try {
            delegatedSslContext.setNewSslContext(buildContext(certificateEvent));
            lastCertificate = certificateEvent;
            if (LOG.isDebugEnabled()) {
                LOG.debug("New certificate received and replaced the proxied SSL context");
            }
        } catch (RuntimeException e) {
            if (!delegatedSslContext.hasSslContext()) {
                // nothing to serve: fail like the server does for an invalid SSL configuration without ACME
                throw e;
            }
            if (LOG.isErrorEnabled()) {
                LOG.error("Failed to build the SSL context, keeping the previous one", e);
            }
        }
    }

    /**
     * Rebuild the context from the last certificate, applying the current configuration. The server
     * calls {@link #build()} again for a configuration refresh.
     */
    private synchronized void rebuild() {
        CertificateEvent certificate = lastCertificate;
        if (certificate == null) {
            return;
        }
        try {
            delegatedSslContext.setNewSslContext(buildContext(certificate));
        } catch (RuntimeException e) {
            if (LOG.isErrorEnabled()) {
                LOG.error("Failed to rebuild the SSL context for the refreshed configuration, keeping the previous one", e);
            }
        }
    }

    /**
     * Build the context for the certificate of an event. A TLS-ALPN-01 validation certificate is
     * served for the {@code acme-tls/1} protocol only.
     *
     * @param certificateEvent The event
     * @return The context
     */
    SslContext buildContext(CertificateEvent certificateEvent) {
        X509Certificate[] chain = certificateEvent.isValidationCert()
            ? new X509Certificate[]{certificateEvent.getCert()}
            : certificateEvent.getFullCertificateChain();
        MaterialSslBuilder builder = new MaterialSslBuilder(
            certificateEvent.getDomainKeyPair().getPrivate(), chain, certificateEvent.isValidationCert());
        return builder.build(ssl)
            .orElseThrow(() -> new SslConfigurationException("No SSL context was built"));
    }

    @Override
    public ServerSslConfiguration getSslConfiguration() {
        return ssl;
    }

    /**
     * The context that serves the current ACME certificate, replaced on each {@link CertificateEvent}.
     * The server calls this when its listeners start or are refreshed, so the context is rebuilt
     * from the last certificate here to apply a changed configuration.
     *
     * @return Optional SslContext
     */
    @Override
    public Optional<SslContext> build() {
        rebuild();
        return Optional.of(delegatedSslContext);
    }

    /**
     * The server's standard builder, serving the ACME key material instead of the configured key store.
     */
    private final class MaterialSslBuilder extends AbstractServerSslBuilder {
        private final PrivateKey key;
        private final X509Certificate[] chain;
        private final boolean validation;

        MaterialSslBuilder(PrivateKey key, X509Certificate[] chain, boolean validation) {
            super(resourceResolver, httpServerConfiguration);
            this.key = key;
            this.chain = chain;
            this.validation = validation;
        }

        @Override
        public ServerSslConfiguration getSslConfiguration() {
            return ssl;
        }

        @Override
        protected KeyManagerFactory getKeyManagerFactory(SslConfiguration ssl) {
            try {
                KeyStore keyStore = KeyStore.getInstance("PKCS12");
                keyStore.load(null, null);
                keyStore.setKeyEntry(KEY_ALIAS, key, KEY_PASSWORD, chain);
                KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                keyManagerFactory.init(keyStore, KEY_PASSWORD);
                return keyManagerFactory;
            } catch (Exception e) {
                throw new SslConfigurationException(e);
            }
        }

        @Override
        protected void processBuilder(SslContextBuilder sslBuilder, SslConfiguration ssl, HttpVersion httpVersion) {
            if (NettyTlsUtils.useOpenssl(ssl)) {
                // the reference counted engine core selects needs an explicit release, which a replaced
                // context does not get from DelegatedSslContext; this engine is released when collected
                sslBuilder.sslProvider(SslProvider.OPENSSL);
            }
            if (validation) {
                // the ACME server does not present a client certificate
                sslBuilder.clientAuth(ClientAuth.NONE);
                // the validation certificate is only for the ACME server, replacing the HTTP protocols
                sslBuilder.applicationProtocolConfig(new ApplicationProtocolConfig(
                    ApplicationProtocolConfig.Protocol.ALPN,
                    // NO_ADVERTISE is currently the only mode supported by both OpenSsl and JDK providers.
                    ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                    // ACCEPT is currently the only mode supported by both OpenSsl and JDK providers.
                    ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                    TlsAlpn01Challenge.ACME_TLS_1_PROTOCOL));
            }
        }
    }
}
