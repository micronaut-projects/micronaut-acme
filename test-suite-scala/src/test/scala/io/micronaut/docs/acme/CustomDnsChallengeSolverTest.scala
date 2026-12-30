package io.micronaut.docs.acme

import io.micronaut.acme.challenge.dns.DnsChallengeSolver
import io.micronaut.context.ApplicationContext
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Inject
import org.junit.jupiter.api.Assertions.{assertDoesNotThrow, assertEquals, assertInstanceOf}
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.function.Executable

@MicronautTest(startApplication = false)
class CustomDnsChallengeSolverTest:

  @Inject
  private var context: ApplicationContext = scala.compiletime.uninitialized

  @Inject
  private var dnsChallengeSolver: DnsChallengeSolver = scala.compiletime.uninitialized

  @Test
  def theCustomSolverReplacesTheDefaultDnsChallengeSolver(): Unit =
    assertInstanceOf(classOf[CustomDnsChallengeSolver], dnsChallengeSolver)
    assertEquals(1, context.getBeansOfType(classOf[DnsChallengeSolver]).size)

  @Test
  def theCustomSolverCreatesAndDestroysTheChallengeRecord(): Unit =
    val create: Executable = () => dnsChallengeSolver.createRecord("example.com", "79ZNJaxlcLYIFootHL6Rrbh2VUCfFGgPeurVyjoRrS8")
    val destroy: Executable = () => dnsChallengeSolver.destroyRecord("example.com")
    assertDoesNotThrow(create)
    assertDoesNotThrow(destroy)
