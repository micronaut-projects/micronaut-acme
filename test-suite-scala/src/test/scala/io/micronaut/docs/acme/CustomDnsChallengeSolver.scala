package io.micronaut.docs.acme

// tag::imports[]
import io.micronaut.acme.challenge.dns.DnsChallengeSolver
import io.micronaut.context.annotation.Replaces
import jakarta.inject.Singleton
// end::imports[]

// tag::class[]
@Singleton
@Replaces(classOf[DnsChallengeSolver])
class CustomDnsChallengeSolver extends DnsChallengeSolver:

  override def createRecord(domain: String, digest: String): Unit =
    // Create a TXT record for $domain with the key "_acme-challenge" and the value of $digest
    ()

  override def destroyRecord(domain: String): Unit =
    // Remove the TXT record for $domain with the key "_acme-challenge" if it exists
    ()
// end::class[]
