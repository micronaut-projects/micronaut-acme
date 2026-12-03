package io.micronaut.acme.ssl

import io.netty.handler.ssl.util.InsecureTrustManagerFactory

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import java.security.SecureRandom

/**
 * Handshakes with a server using a plain JDK client with the given restrictions.
 */
class TlsProbe {
    static SSLSession handshake(String host, int port, List<String> protocols, List<String> ciphers = null, List<String> groups = null) {
        SSLContext context = SSLContext.getInstance("TLS")
        context.init(null, InsecureTrustManagerFactory.INSTANCE.trustManagers, new SecureRandom())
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
            socket.SSLParameters = parameters
            socket.startHandshake()
            return socket.session
        } finally {
            socket.close()
        }
    }
}
