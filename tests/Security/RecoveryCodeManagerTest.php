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

namespace Austral\SecurityBundle\Tests\Security;

use Austral\SecurityBundle\Security\RecoveryCodeManager;
use Austral\SecurityBundle\Tests\Fixtures\LoggerCollector;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\Core\Exception\AuthenticationServiceException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;

final class RecoveryCodeManagerTest extends TestCase
{
  /**
   * testACodeIsUsedWhenItIsChecked
   *
   * @return void
   */
  public function testACodeIsUsedWhenItIsChecked(): void
  {
    $kit = new SecurityKit();
    $clock = new MockClock('2026-12-22 10:00:00');
    $twoFactor = $kit->twoFactor($clock);
    $user = $kit->user();
    $codes = $twoFactor->confirm($user, TwoFactorManager::METHOD_TOTP, $kit->totp($twoFactor->startTotp($user)->secret, $clock));
    $manager = new RecoveryCodeManager($twoFactor);

    self::assertFalse($manager->isBackupCode(new \stdClass(), $codes[0]), 'Not a user of Austral.');
    self::assertFalse($manager->isBackupCode($user, '123456'), 'The code of the application.');
    self::assertTrue($manager->isBackupCode($user, $codes[0]));
    self::assertCount(9, $user->getTwoFactorRecoveryCodes());
    self::assertFalse($manager->isBackupCode($user, $codes[0]));
    $manager->invalidateBackupCode($user, $codes[0]);
    self::assertCount(9, $user->getTwoFactorRecoveryCodes(), 'Nothing more to use.');
  }

  /**
   * testTooManyCodes
   *
   * @return void
   */
  public function testTooManyCodes(): void
  {
    $kit = new SecurityKit();
    $clock = new MockClock('2026-12-22 10:00:00');
    $twoFactor = $kit->twoFactor($clock, ['attemptsLimit' => 1]);
    $user = $kit->user();
    $codes = $twoFactor->confirm($user, TwoFactorManager::METHOD_TOTP, $kit->totp($twoFactor->startTotp($user)->secret, $clock));
    $manager = new RecoveryCodeManager($twoFactor);
    self::assertFalse($manager->isBackupCode($user, '2222-2222-2222'));

    try
    {
      $manager->isBackupCode($user, $codes[0]);
      self::fail('No attempt left.');
    }
    catch (TooManyLoginAttemptsAuthenticationException $exception)
    {
      self::assertSame(15, $exception->getMessageData()['%minutes%'], 'The page of the login shows it.');
    }
    self::assertCount(10, $user->getTwoFactorRecoveryCodes(), 'The code is kept.');
  }

  /**
   * testWithoutTheKeyTheCodeIsRefusedAndLogged
   *
   * @return void
   */
  public function testWithoutTheKeyTheCodeIsRefusedAndLogged(): void
  {
    $kit = new SecurityKit();
    $clock = new MockClock('2026-12-22 10:00:00');
    $user = $kit->user();
    $codes = $kit->twoFactor($clock)->confirm($user, TwoFactorManager::METHOD_TOTP, $kit->totp($kit->twoFactor($clock)->startTotp($user)->secret, $clock));
    $logger = new LoggerCollector();
    $manager = new RecoveryCodeManager($kit->twoFactor($clock, key: null), $logger);

    try
    {
      $manager->isBackupCode($user, $codes[0]);
      self::fail('The code cannot be checked.');
    }
    catch (AuthenticationServiceException $exception)
    {
      self::assertStringNotContainsString('encryption_key', $exception->getMessage(), 'The page of the login shows nothing of the configuration.');
    }
    self::assertCount(1, $logger->messages);
    self::assertStringContainsString('critical: The two-factor code cannot be checked: "austral_security.two_factor.encryption_key"', $logger->messages[0]);
    self::assertStringNotContainsString($codes[0], $logger->messages[0]);
  }
}
