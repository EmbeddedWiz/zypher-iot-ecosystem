/**
 * @file ZypherCaTrust.kt
 * @brief Trust anchor for the secure transport: ONLY the project CA.
 *
 * System roots are deliberately not included, so a public CA can never mint a
 * certificate that the app would accept for a Zypher device.
 */

package com.embeddedwiz.mcunix.security

import android.content.Context
import com.embeddedwiz.mcunix.R
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

object ZypherCaTrust {

    /** @brief Load the PEM-encoded project CA from res/raw. */
    fun loadCa(context: Context): X509Certificate {
        context.resources.openRawResource(R.raw.zypher_ca).use { input ->
            val factory = CertificateFactory.getInstance("X.509")
            return factory.generateCertificate(input) as X509Certificate
        }
    }

    /** @brief SSLSocketFactory that trusts exactly one CA certificate. */
    fun sslSocketFactory(ca: X509Certificate): SSLSocketFactory {
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType())
        keyStore.load(null, null)
        keyStore.setCertificateEntry("zypher_ca", ca)

        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(keyStore)

        val context = SSLContext.getInstance("TLS")
        context.init(null, tmf.trustManagers, null)
        return context.socketFactory
    }
}
