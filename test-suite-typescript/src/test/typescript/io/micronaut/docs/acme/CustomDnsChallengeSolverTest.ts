import { DnsChallengeSolver } from "java:io.micronaut.acme.challenge.dns";
import { ApplicationContext } from "java:io.micronaut.context";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { CustomDnsChallengeSolver } from "./CustomDnsChallengeSolver";

@MicronautTest({ startApplication: false })
export class CustomDnsChallengeSolverTest {

    @Inject
    private context!: ApplicationContext;

    @Inject
    private dnsChallengeSolver!: DnsChallengeSolver;

    @Test
    theCustomSolverReplacesTheDefaultDnsChallengeSolver(): void {
        Assertions.assertTrue(this.dnsChallengeSolver instanceof CustomDnsChallengeSolver);
        Assertions.assertEquals(1, this.context.getBeansOfType(DnsChallengeSolver).size());
    }

    @Test
    theCustomSolverCreatesAndDestroysTheChallengeRecord(): void {
        this.dnsChallengeSolver.createRecord("example.com", "79ZNJaxlcLYIFootHL6Rrbh2VUCfFGgPeurVyjoRrS8");
        this.dnsChallengeSolver.destroyRecord("example.com");
    }
}
