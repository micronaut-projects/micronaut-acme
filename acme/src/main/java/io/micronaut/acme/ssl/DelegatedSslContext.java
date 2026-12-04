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

import io.netty.buffer.ByteBufAllocator;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.handler.ssl.ApplicationProtocolNegotiator;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslHandler;
import io.netty.handler.ssl.SslHandshakeCompletionEvent;
import io.netty.util.ReferenceCountUtil;
import org.jspecify.annotations.Nullable;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSessionContext;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Allows for netty SslContext to be delegated to another as well as switched out at runtime.
 * <p>
 * A TLS-ALPN-01 validation context only completes handshakes: a connection made with it is closed
 * once the handshake completes, before any application data reaches the server.
 */
public class DelegatedSslContext extends SslContext {

    /**
     * Engines and handlers are created under the read lock, and contexts are replaced and released
     * under the write lock, so that a released context never creates an engine.
     */
    private final ReadWriteLock lock = new ReentrantReadWriteLock();
    @Nullable
    private volatile SslContext ctx; // NOSONAR java:S3077 only the reference is published, the context is thread safe
    private volatile boolean validation;

    /**
     * Creates a new DelegatedSslContext with the SslContext to be delegated to.
     *
     * @param ctx {@link SslContext}
     */
    DelegatedSslContext(@Nullable SslContext ctx) {
        this.ctx = ctx;
    }

    /**
     * Replace the context to delegate to.
     *
     * @param sslContext The new context, or {@code null} for none
     * @param validation Whether the new context serves a TLS-ALPN-01 validation certificate
     * @param release    Contexts to release once no engine can be created from them anymore
     */
    final void replace(@Nullable SslContext sslContext, boolean validation, @Nullable SslContext... release) {
        lock.writeLock().lock();
        try {
            this.ctx = sslContext;
            this.validation = validation;
            for (SslContext context : release) {
                if (context != null && context != sslContext) {
                    ReferenceCountUtil.release(context);
                }
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * @return Whether a context to delegate to has been set
     */
    final boolean hasSslContext() {
        return ctx != null;
    }

    private SslContext current() {
        SslContext context = ctx;
        if (context == null) {
            throw new IllegalStateException("No ACME certificate is available yet");
        }
        return context;
    }

    @Override
    public final boolean isClient() {
        return current().isClient();
    }

    @Override
    public final List<String> cipherSuites() {
        return current().cipherSuites();
    }

    @Override
    public final long sessionCacheSize() {
        return current().sessionCacheSize();
    }

    @Override
    public final long sessionTimeout() {
        return current().sessionTimeout();
    }

    @Override
    public final ApplicationProtocolNegotiator applicationProtocolNegotiator() {
        return current().applicationProtocolNegotiator();
    }

    @Override
    public final SSLEngine newEngine(ByteBufAllocator alloc) {
        lock.readLock().lock();
        try {
            return current().newEngine(alloc);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public final SSLEngine newEngine(ByteBufAllocator alloc, String peerHost, int peerPort) {
        lock.readLock().lock();
        try {
            return current().newEngine(alloc, peerHost, peerPort);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public final SSLSessionContext sessionContext() {
        return current().sessionContext();
    }

    @Override
    protected final SslHandler newHandler(ByteBufAllocator alloc, boolean startTls) {
        return handler(alloc, null, -1, startTls, null);
    }

    @Override
    protected final SslHandler newHandler(ByteBufAllocator alloc, boolean startTls, Executor executor) {
        return handler(alloc, null, -1, startTls, executor);
    }

    @Override
    protected final SslHandler newHandler(ByteBufAllocator alloc, String peerHost, int peerPort, boolean startTls) {
        return handler(alloc, peerHost, peerPort, startTls, null);
    }

    @Override
    protected final SslHandler newHandler(ByteBufAllocator alloc, String peerHost, int peerPort, boolean startTls, Executor executor) {
        return handler(alloc, peerHost, peerPort, startTls, executor);
    }

    private SslHandler handler(ByteBufAllocator alloc, @Nullable String peerHost, int peerPort, boolean startTls, @Nullable Executor executor) {
        lock.readLock().lock();
        try {
            SslContext context = current();
            if (validation || startTls) {
                SSLEngine engine = peerHost == null ? context.newEngine(alloc) : context.newEngine(alloc, peerHost, peerPort);
                if (validation) {
                    return executor == null ? new ValidationSslHandler(engine, startTls) : new ValidationSslHandler(engine, startTls, executor);
                }
                return executor == null ? new SslHandler(engine, true) : new SslHandler(engine, true, executor);
            }
            // the context's own handler, e.g. without the JDK compatibility mode of OpenSSL engines
            if (peerHost == null) {
                return executor == null ? context.newHandler(alloc) : context.newHandler(alloc, executor);
            }
            return executor == null ? context.newHandler(alloc, peerHost, peerPort) : context.newHandler(alloc, peerHost, peerPort, executor);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * The handler of a validation connection, which closes the connection after the handshake.
     */
    private static final class ValidationSslHandler extends SslHandler {
        ValidationSslHandler(SSLEngine engine, boolean startTls) {
            super(engine, startTls);
        }

        ValidationSslHandler(SSLEngine engine, boolean startTls, Executor executor) {
            super(engine, startTls, executor);
        }

        @Override
        public void handlerAdded(ChannelHandlerContext ctx) throws Exception {
            super.handlerAdded(ctx);
            // directly after this handler, before the handlers the server adds for HTTP
            ctx.pipeline().addAfter(ctx.name(), null, new HandshakeOnlyHandler());
        }
    }

    /**
     * Closes the connection once the handshake completes and drops any application data, so that a
     * validation connection never reaches the server's HTTP handling (RFC 8737).
     */
    private static final class HandshakeOnlyHandler extends ChannelInboundHandlerAdapter {
        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
            if (evt instanceof SslHandshakeCompletionEvent) {
                ctx.close();
            } else {
                super.userEventTriggered(ctx, evt);
            }
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            ReferenceCountUtil.release(msg);
        }
    }
}
