package io.micronaut.acme.ssl

import io.netty.handler.ssl.util.InsecureTrustManagerFactory

import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import java.nio.charset.StandardCharsets
import java.security.SecureRandom

/**
 * Connects to a server using a plain JDK client with the given restrictions.
 */
class TlsProbe {
    static SSLSession handshake(String host, int port, List<String> protocols, List<String> ciphers = null, List<String> groups = null) {
        SSLSocket socket = connect(host, port, protocols, ciphers, groups, null, null)
        try {
            return socket.session
        } finally {
            socket.close()
        }
    }

    /**
     * Send an HTTP request after the handshake.
     *
     * @return The response, empty when the server closed the connection without one
     */
    static String request(String host, int port, List<String> protocols, KeyManager[] keyManagers = null, List<String> alpn = null) {
        SSLSocket socket = connect(host, port, protocols, null, null, keyManagers, alpn)
        try {
            socket.outputStream.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII))
            socket.outputStream.flush()
            return new String(socket.inputStream.readAllBytes(), StandardCharsets.US_ASCII)
        } finally {
            socket.close()
        }
    }

    static SSLSocket connect(String host, int port, List<String> protocols, List<String> ciphers, List<String> groups,
                             KeyManager[] keyManagers, List<String> alpn) {
        SSLContext context = SSLContext.getInstance("TLS")
        context.init(keyManagers, InsecureTrustManagerFactory.INSTANCE.trustManagers, new SecureRandom())
        SSLSocket socket = (SSLSocket) context.socketFactory.createSocket(host, port)
        try {
            socket.soTimeout = 10_000
            SSLParameters parameters = socket.SSLParameters
            parameters.protocols = protocols as String[]
            if (ciphers != null) {
                parameters.cipherSuites = ciphers as String[]
            }
            if (groups != null) {
                parameters.namedGroups = groups as String[]
            }
            if (alpn != null) {
                parameters.applicationProtocols = alpn as String[]
            }
            socket.SSLParameters = parameters
            socket.startHandshake()
            return socket
        } catch (Exception e) {
            socket.close()
            throw e
        }
    }
}
