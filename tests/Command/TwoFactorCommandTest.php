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

use Austral\SecurityBundle\Command\TwoFactorCommand;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class TwoFactorCommandTest extends TestCase
{
  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * @var MockClock
   */
  private MockClock $clock;

  /**
   * @var TwoFactorManager
   */
  private TwoFactorManager $twoFactor;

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
    $this->clock = new MockClock('2026-12-22 10:00:00');
    $this->twoFactor = $this->kit->twoFactor($this->clock, ['requiredRoles' => [UserInterface::ROLE_USER_ACCESS]]);
    $this->tester = new CommandTester(new TwoFactorCommand($this->kit->users, $this->twoFactor));
  }

  /**
   * testTheMethodOfAUserIsShown
   *
   * @return void
   */
  public function testTheMethodOfAUserIsShown(): void
  {
    $user = $this->kit->user();
    self::assertSame(Command::SUCCESS, $this->tester->execute(['--email' => 'jane@austral.dev']));
    self::assertMatchesRegularExpression('/Method\s+none/', $this->tester->getDisplay());

    $secret = $this->twoFactor->startTotp($user)->secret;
    $this->twoFactor->confirm($user, TwoFactorManager::METHOD_TOTP, $this->kit->totp($secret, $this->clock));
    self::assertSame(Command::SUCCESS, $this->tester->execute(['--email' => 'jane@austral.dev']));
    $display = $this->tester->getDisplay();
    self::assertMatchesRegularExpression('/Method\s+totp/', $display);
    self::assertStringContainsString('2026-12-22 10:00', $display);
    self::assertMatchesRegularExpression('/Recovery codes left\s+10/', $display);
    self::assertMatchesRegularExpression('/Required\s+yes/', $display);
    self::assertStringNotContainsString($secret, $display);
    self::assertStringNotContainsString((string) $user->getTwoFactorSecret(), $display);
  }

  /**
   * testTheMethodOfAUserIsRemovedEvenWhenItIsRequired
   *
   * @return void
   */
  public function testTheMethodOfAUserIsRemovedEvenWhenItIsRequired(): void
  {
    $user = $this->kit->user();
    $this->twoFactor->confirm($user, TwoFactorManager::METHOD_TOTP, $this->kit->totp($this->twoFactor->startTotp($user)->secret, $this->clock));

    self::assertSame(Command::SUCCESS, $this->tester->execute(['--email' => 'jane@austral.dev', '--reset' => true]));
    self::assertStringContainsString('The two-factor authentication of jane@austral.dev is removed.', $this->tester->getDisplay());
    $this->kit->clear();
    $user = $this->kit->users->retrieveByEmail('jane@austral.dev');
    self::assertNotNull($user);
    self::assertNull($user->getTwoFactorMethod());
    self::assertSame([], $user->getTwoFactorRecoveryCodes());
  }

  /**
   * testInvalidOptions
   *
   * @return void
   */
  public function testInvalidOptions(): void
  {
    self::assertSame(Command::INVALID, $this->tester->execute([]));
    self::assertStringContainsString('--email is required', $this->tester->getDisplay());

    self::assertSame(Command::FAILURE, $this->tester->execute(['--email' => 'john@austral.dev', '--reset' => true]));
    self::assertStringContainsString('No user john@austral.dev.', $this->tester->getDisplay());
  }
}
