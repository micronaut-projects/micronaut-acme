package io.micronaut.acme.ssl

import io.netty.bootstrap.ServerBootstrap
import io.netty.buffer.Unpooled
import io.netty.channel.Channel
import io.netty.channel.ChannelFutureListener
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelInboundHandlerAdapter
import io.netty.channel.ChannelInitializer
import io.netty.channel.EventLoopGroup
import io.netty.channel.MultiThreadIoEventLoopGroup
import io.netty.channel.nio.NioIoHandler
import io.netty.channel.socket.nio.NioServerSocketChannel
import io.netty.handler.ssl.SslContext
import io.netty.util.ReferenceCountUtil

import java.nio.charset.StandardCharsets

/**
 * A TLS server that answers any data with an HTTP response, adding its handlers like the HTTP server
 * does: the context's handler first, the application handlers after it.
 */
class TestTlsServer implements Closeable {
    static final String RESPONSE = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

    private final EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory())
    private final Channel channel
    final int port

    TestTlsServer(SslContext sslContext) {
        channel = new ServerBootstrap()
                .group(group)
                .channel(NioServerSocketChannel)
                .childHandler(new ChannelInitializer<Channel>() {
                    @Override
                    protected void initChannel(Channel ch) {
                        ch.pipeline().addLast(sslContext.newHandler(ch.alloc()))
                        ch.pipeline().addLast(new ChannelInboundHandlerAdapter() {
                            @Override
                            void channelRead(ChannelHandlerContext ctx, Object msg) {
                                ReferenceCountUtil.release(msg)
                                ctx.writeAndFlush(Unpooled.copiedBuffer(RESPONSE, StandardCharsets.US_ASCII))
                                        .addListener(ChannelFutureListener.CLOSE)
                            }
                        })
                    }
                })
                .bind("127.0.0.1", 0).sync().channel()
        port = ((InetSocketAddress) channel.localAddress()).port
    }

    @Override
    void close() {
        channel.close().sync()
        group.shutdownGracefully(0, 1, java.util.concurrent.TimeUnit.SECONDS).sync()
    }
}
