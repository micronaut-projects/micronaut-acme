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
import io.micronaut.core.order.Ordered;
import io.micronaut.http.HttpVersion;
import io.micronaut.http.netty.NettyTlsUtils;
import io.micronaut.http.server.HttpServerConfiguration;
import io.micronaut.http.server.netty.ssl.AbstractServerSslBuilder;
import io.micronaut.http.server.netty.ssl.CertificateProvidedSslBuilder;
import io.micronaut.http.server.netty.ssl.ServerSslBuilder;
import io.micronaut.http.ssl.ServerSslConfiguration;
import io.micronaut.http.ssl.SslConfiguration;
import io.micronaut.http.ssl.SslConfigurationException;
import io.micronaut.runtime.context.scope.refresh.RefreshEvent;
import io.micronaut.runtime.context.scope.refresh.RefreshEventListener;
import io.micronaut.runtime.event.annotation.EventListener;
import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import io.netty.util.ReferenceCountUtil;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.shredzone.acme4j.challenge.TlsAlpn01Challenge;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Optional;
import java.util.Set;

/**
 * The Netty implementation of {@link ServerSslBuilder} that serves the ACME certificate. Until the
 * first certificate is available, TLS connections are refused.
 * <p>
 * The context of an issued certificate is built by the server's standard SSL builder from the ACME
 * key material, so the {@link ServerSslConfiguration} (protocols, ciphers, client authentication,
 * trust store, SSL provider and, where supported, key exchange groups) applies to it as it does
 * without ACME. A refresh of the SSL configuration rebuilds it.
 * <p>
 * A TLS-ALPN-01 validation certificate is served while a challenge is in progress. Its context only
 * offers {@code acme-tls/1}, uses the TLS defaults and no client authentication, since the ACME
 * server neither presents a client certificate nor needs the application's TLS policy, and its
 * connections are closed after the handshake, so that they never reach the application.
 */
@Singleton
@Replaces(CertificateProvidedSslBuilder.class)
public class AcmeSSLContextBuilder implements ServerSslBuilder, RefreshEventListener, Ordered {

    private static final Logger LOG = LoggerFactory.getLogger(AcmeSSLContextBuilder.class);

    private final DelegatedSslContext delegatedSslContext = new DelegatedSslContext(null);
    private final ServerSslConfiguration ssl;
    private final ResourceResolver resourceResolver;
    private final HttpServerConfiguration httpServerConfiguration;

    /**
     * The latest issued certificate, also when its context could not be built, so that a refresh
     * that fixes the configuration retries it.
     */
    @Nullable
    private CertificateEvent issuedCertificate;
    /**
     * The context of the last issued certificate that could be built.
     */
    @Nullable
    private SslContext issuedContext;
    /**
     * The context of the validation certificate, while it is served instead of the issued one.
     */
    @Nullable
    private SslContext validationContext;
    /**
     * Whether the SSL configuration changed since the issued context was built.
     */
    private volatile boolean stale;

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
     * <p>
     * A validation certificate whose context cannot be built fails, so that the challenge is not
     * triggered. An issued certificate whose context cannot be built fails when there is no previous
     * certificate to serve, like the server fails for an invalid SSL configuration without ACME;
     * otherwise the previous certificate is served and the new one is retried when the SSL
     * configuration is refreshed.
     *
     * @param certificateEvent {@link CertificateEvent}
     * @throws SslConfigurationException If the context cannot be built and there is nothing to serve
     */
    @EventListener
    synchronized void onNewCertificate(CertificateEvent certificateEvent) {
        if (certificateEvent.isValidationCert()) {
            SslContext context = buildValidationContext(certificateEvent);
            delegatedSslContext.replace(context, true, validationContext);
            validationContext = context;
            if (LOG.isDebugEnabled()) {
                LOG.debug("Serving the TLS-ALPN-01 validation certificate");
            }
            return;
        }
        issuedCertificate = certificateEvent;
        try {
            SslContext context = buildIssuedContext(certificateEvent);
            // also replaces a validation certificate, whose challenge is over
            delegatedSslContext.replace(context, false, issuedContext, validationContext);
            issuedContext = context;
            validationContext = null;
            stale = false;
            if (LOG.isDebugEnabled()) {
                LOG.debug("New certificate received and replaced the proxied SSL context");
            }
        } catch (SslConfigurationException e) {
            SslContext previous = issuedContext;
            if (previous == null) {
                throw e;
            }
            // also instead of a validation certificate, whose challenge is over
            delegatedSslContext.replace(previous, false, validationContext);
            validationContext = null;
            if (LOG.isErrorEnabled()) {
                LOG.error("Failed to build the SSL context for the new ACME certificate, serving the previous one until the SSL configuration is refreshed", e);
            }
        }
    }

    /**
     * Serve a rebuilt issued context, unless a validation certificate is served.
     */
    private void install(SslContext context) {
        if (validationContext == null) {
            delegatedSslContext.replace(context, false, issuedContext);
        } else {
            // nothing creates engines from the previous issued context while it is not served
            ReferenceCountUtil.release(issuedContext);
        }
        issuedContext = context;
    }

    /**
     * Rebuild the issued context for a changed SSL configuration.
     *
     * @throws SslConfigurationException If the context cannot be built; the previous one is kept
     */
    private synchronized void rebuild() {
        if (!stale) {
            return;
        }
        CertificateEvent certificate = issuedCertificate;
        if (certificate != null) {
            install(buildIssuedContext(certificate));
        }
        stale = false;
    }

    private SslContext buildIssuedContext(CertificateEvent certificateEvent) {
        SslContext context;
        try {
            context = new MaterialSslBuilder(certificateEvent.getDomainKeyPair().getPrivate(), certificateEvent.getFullCertificateChain())
                .build(ssl)
                .orElseThrow(() -> new SslConfigurationException("No SSL context was built"));
        } catch (SslConfigurationException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new SslConfigurationException("Failed to build the SSL context for the ACME certificate", e);
        }
        verify(context);
        return context;
    }

    private SslContext buildValidationContext(CertificateEvent certificateEvent) {
        SslProvider provider = NettyTlsUtils.sslProvider(ssl);
        if (provider != SslProvider.JDK && !SslProvider.isAlpnSupported(provider)) {
            provider = SslProvider.JDK;
        }
        SslContext context;
        try {
            context = SslContextBuilder
                .forServer(certificateEvent.getDomainKeyPair().getPrivate(), certificateEvent.getCert())
                .sslProvider(provider)
                .applicationProtocolConfig(new ApplicationProtocolConfig(
                    ApplicationProtocolConfig.Protocol.ALPN,
                    // NO_ADVERTISE is currently the only mode supported by both OpenSsl and JDK providers.
                    ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                    // ACCEPT is currently the only mode supported by both OpenSsl and JDK providers.
                    ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                    TlsAlpn01Challenge.ACME_TLS_1_PROTOCOL))
                .build();
        } catch (SSLException | RuntimeException e) {
            throw new SslConfigurationException("Failed to build the SSL context for the TLS-ALPN-01 validation certificate", e);
        }
        verify(context);
        return context;
    }

    /**
     * Create an engine, so that settings the engine rejects, such as an unsupported protocol of the
     * JDK provider, fail before the context is served.
     */
    private static void verify(SslContext context) {
        try {
            ReferenceCountUtil.release(context.newEngine(ByteBufAllocator.DEFAULT));
        } catch (RuntimeException e) {
            ReferenceCountUtil.release(context);
            throw new SslConfigurationException("The SSL context for the ACME certificate cannot create an engine", e);
        }
    }

    @Override
    public ServerSslConfiguration getSslConfiguration() {
        return ssl;
    }

    /**
     * The context that serves the current ACME certificate, replaced on each {@link CertificateEvent}.
     * The server calls this when its listeners start or are refreshed, so a changed SSL
     * configuration is applied here.
     *
     * @return Optional SslContext
     * @throws SslConfigurationException If the changed configuration cannot be applied; the previous context is kept
     */
    @Override
    public Optional<SslContext> build() {
        rebuild();
        return Optional.of(delegatedSslContext);
    }

    /**
     * Marks the issued context for a rebuild by the next {@link #build()}. The server calls this for
     * a changed SSL configuration from Micronaut Core 5.3.
     */
    public void invalidate() {
        stale = true;
    }

    @Override
    public void onApplicationEvent(RefreshEvent event) {
        invalidate();
    }

    @Override
    public Set<String> getObservedConfigurationPrefixes() {
        return Set.of(SslConfiguration.PREFIX, ServerSslConfiguration.PREFIX, HttpServerConfiguration.PREFIX + ".http-version");
    }

    @Override
    public int getOrder() {
        // before the server rebuilds its listeners
        return RefreshEventListener.DEFAULT_POSITION - 10;
    }

    /**
     * Release the contexts.
     */
    @PreDestroy
    synchronized void close() {
        delegatedSslContext.replace(null, false, issuedContext, validationContext);
        issuedContext = null;
        validationContext = null;
    }

    /**
     * The server's standard builder, serving the ACME key material instead of the configured key store.
     */
    private final class MaterialSslBuilder extends AbstractServerSslBuilder {
        private final PrivateKey key;
        private final X509Certificate[] chain;

        MaterialSslBuilder(PrivateKey key, X509Certificate[] chain) {
            super(resourceResolver, httpServerConfiguration);
            this.key = key;
            this.chain = chain;
        }

        @Override
        public ServerSslConfiguration getSslConfiguration() {
            return ssl;
        }

        @Override
        protected KeyManagerFactory getKeyManagerFactory(SslConfiguration ssl) {
            // an empty factory to start the builder with, the key material is set by processBuilder
            try {
                KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                keyManagerFactory.init((KeyStore) null, null);
                return keyManagerFactory;
            } catch (Exception e) {
                throw new SslConfigurationException(e);
            }
        }

        @Override
        protected void processBuilder(SslContextBuilder sslBuilder, SslConfiguration ssl, HttpVersion httpVersion) {
            sslBuilder.keyManager(key, chain);
        }
    }
}
