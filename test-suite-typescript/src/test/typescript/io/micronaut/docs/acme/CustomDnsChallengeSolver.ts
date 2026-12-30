// tag::imports[]
import { DnsChallengeSolver } from "java:io.micronaut.acme.challenge.dns";
import { Replaces } from "java:io.micronaut.context.annotation";
import { Singleton } from "java:jakarta.inject";
// end::imports[]

// tag::class[]
@Singleton
@Replaces(DnsChallengeSolver)
export class CustomDnsChallengeSolver implements DnsChallengeSolver {

    createRecord(domain: string, digest: string): void {
        // Create a TXT record for `domain` with the key "_acme-challenge" and the value of `digest`
    }

    destroyRecord(domain: string): void {
        // Remove the TXT record for `domain` with the key "_acme-challenge" if it exists
    }
}
// end::class[]
