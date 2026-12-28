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

namespace Austral\SecurityBundle\Tests\Command;

use Austral\SecurityBundle\Command\PasskeyCommand;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class PasskeyCommandTest extends TestCase
{
  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * @var CommandTester
   */
  private CommandTester $tester;

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->tester = new CommandTester(new PasskeyCommand($this->kit->users, $this->kit->passkeyManager(new MockClock())));
  }

  /**
   * testThePasskeysAreShown
   *
   * @return void
   */
  public function testThePasskeysAreShown(): void
  {
    $user = $this->kit->user('jane@austral.test', username: 'jane');
    $this->kit->passkeys->saveUse($this->kit->passkey($user), '{"counter":2}', new \DateTimeImmutable('2026-12-28 12:30:00'));
    $this->kit->passkey($user, 'Laptop');

    foreach (['jane', ' jane@austral.test '] as $login)
    {
      self::assertSame(Command::SUCCESS, $this->tester->execute(['login' => $login]));
      $display = $this->tester->getDisplay();
      self::assertMatchesRegularExpression('/Phone\s+www\.austral-docs\.test\s+2026-12-28 10:00\s+2026-12-28 12:30/', $display);
      self::assertMatchesRegularExpression('/Laptop\s+www\.austral-docs\.test\s+2026-12-28 10:00\s+-/', $display);
      self::assertStringNotContainsString('counter', $display);
    }
    self::assertCount(2, $this->kit->passkeys->selectByUser($user));
  }

  /**
   * testThePasskeysAreRemoved
   *
   * @return void
   */
  public function testThePasskeysAreRemoved(): void
  {
    $user = $this->kit->user('jane@austral.test');
    $this->kit->passkey($user);
    $this->kit->passkey($user, 'Laptop');
    $version = $user->getTrustedTokenVersion();

    self::assertSame(Command::SUCCESS, $this->tester->execute(['login' => 'jane@austral.test', '--remove' => true]));
    self::assertStringContainsString('The passkeys of jane@austral.test are removed.', $this->tester->getDisplay());
    self::assertFalse($this->kit->passkeys->hasPasskey($user));
    self::assertNotSame($version, $user->getTrustedTokenVersion(), 'His sessions are closed.');

    self::assertSame(Command::SUCCESS, $this->tester->execute(['login' => 'jane@austral.test', '--remove' => true]));
    self::assertStringContainsString('jane@austral.test has no passkey.', $this->tester->getDisplay());
  }

  /**
   * testAnUnknownUser
   *
   * @return void
   */
  public function testAnUnknownUser(): void
  {
    self::assertSame(Command::FAILURE, $this->tester->execute(['login' => 'john@austral.test', '--remove' => true]));
    self::assertStringContainsString('No user john@austral.test.', $this->tester->getDisplay());
  }
}
