<?php

/*
 * This file is part of the Austral Security Bundle package.
 *
 * (c) Austral <support@austral.dev>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Austral\SecurityBundle\Tests\Passkey;

use Austral\SecurityBundle\Passkey\PasskeyChallenges;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

final class PasskeyChallengesTest extends TestCase
{
  private const string ORIGIN = 'https://www.austral.test';

  /**
   * @var MockClock
   */
  private MockClock $clock;

  /**
   * @var Session
   */
  private Session $session;

  /**
   * @var PasskeyChallenges
   */
  private PasskeyChallenges $challenges;

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->clock = new MockClock('2026-12-28 10:00:00');
    $this->session = new Session(new MockArraySessionStorage());
    $this->challenges = new PasskeyChallenges($this->clock);
  }

  /**
   * testAChallengeIsUsedOnce
   *
   * @return void
   */
  public function testAChallengeIsUsedOnce(): void
  {
    $challenge = $this->challenges->create($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'austral.test');

    self::assertSame(32, \strlen($challenge));
    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'unknown'));
    self::assertNull($this->challenges->take(new Session(new MockArraySessionStorage()), PasskeyChallenges::LOGIN, self::ORIGIN, $challenge), 'Another session.');
    self::assertSame('austral.test', $this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $challenge));
    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $challenge));
  }

  /**
   * testAChallengeExpires
   *
   * @return void
   */
  public function testAChallengeExpires(): void
  {
    $first = $this->challenges->create($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'austral.test');
    $second = $this->challenges->create($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'austral.test');

    $this->clock->sleep(PasskeyChallenges::LIFETIME - 1);
    self::assertSame('austral.test', $this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $first));
    $this->clock->sleep(1);
    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $second));
  }

  /**
   * testAChallengeIsTheOneOfItsKind
   * It is lost when it is taken for something else.
   *
   * @return void
   */
  public function testAChallengeIsTheOneOfItsKind(): void
  {
    $registration = $this->challenges->create($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, 'austral.test');
    $login = $this->challenges->create($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'austral.test');

    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $registration));
    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, $login));
    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, $registration), 'Already taken.');
    self::assertNull($this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $login), 'Already taken.');
  }

  /**
   * testAChallengeIsTheOneOfItsUser
   *
   * @return void
   */
  public function testAChallengeIsTheOneOfItsUser(): void
  {
    foreach (['john', null, ''] as $other)
    {
      $challenge = $this->challenges->create($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, 'austral.test', 'jane');
      self::assertNull($this->challenges->take($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, $challenge, $other));
    }
    $challenge = $this->challenges->create($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, 'austral.test', 'jane');
    self::assertSame('austral.test', $this->challenges->take($this->session, PasskeyChallenges::REGISTRATION, self::ORIGIN, $challenge, 'jane'));
  }

  /**
   * testAChallengeIsTheOneOfItsOrigin
   * The session can be shared by several hosts.
   *
   * @return void
   */
  public function testAChallengeIsTheOneOfItsOrigin(): void
  {
    foreach (['https://admin.austral.test', 'http://www.austral.test', 'https://www.austral.test:8443'] as $origin)
    {
      $challenge = $this->challenges->create($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'austral.test');
      self::assertNull($this->challenges->take($this->session, PasskeyChallenges::LOGIN, $origin, $challenge));
    }
  }

  /**
   * testTheOldestChallengesAreForgottenOverTheLimit
   *
   * @return void
   */
  public function testTheOldestChallengesAreForgottenOverTheLimit(): void
  {
    $challenges = [];
    for ($i = 0; $i < 12; ++$i)
    {
      $challenges[] = $this->challenges->create($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, 'austral.test');
    }
    $taken = array_map(fn (string $challenge): ?string => $this->challenges->take($this->session, PasskeyChallenges::LOGIN, self::ORIGIN, $challenge), $challenges);

    self::assertSame([null, null, ...array_fill(0, 10, 'austral.test')], $taken);
  }
}
