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

namespace Austral\SecurityBundle\Tests\TwoFactor;

use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;
use PHPUnit\Framework\TestCase;

/**
 * The updates are conditions of the database: a user read before another request changed the row (detached here) gets
 * the same answers.
 */
final class TwoFactorStorageTest extends TestCase
{
  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * @var TwoFactorStorage
   */
  private TwoFactorStorage $storage;

  /**
   * @var User
   */
  private User $user;

  /**
   * @var \DateTimeImmutable
   */
  private \DateTimeImmutable $now;

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->storage = new TwoFactorStorage($this->kit->users);
    $this->user = $this->kit->user();
    $this->now = new \DateTimeImmutable('2026-12-22 10:00:00');
  }

  /**
   * testTheAttemptsAreCountedInTheDatabase
   *
   * @return void
   */
  public function testTheAttemptsAreCountedInTheDatabase(): void
  {
    $other = $this->kit->user('john@austral.dev');
    $this->kit->clear();

    self::assertTrue($this->reserve('2026-12-22 10:00:00'));
    self::assertTrue($this->reserve('2026-12-22 10:05:00'));
    self::assertFalse($this->reserve('2026-12-22 10:14:59'), 'The interval starts with the first attempt.');
    self::assertTrue($this->storage->reserveAttempt($other, 2, $this->now, $this->now->modify('-15 minutes')), 'Another user has his own attempts.');
    self::assertTrue($this->reserve('2026-12-22 10:15:00'), 'A new interval.');
    self::assertTrue($this->reserve('2026-12-22 10:15:00'));
    self::assertFalse($this->reserve('2026-12-22 10:15:00'));

    $this->storage->clearAttempts($this->user);
    self::assertTrue($this->reserve('2026-12-22 10:15:00'));
  }

  /**
   * testAnEmailCodeIsUsedOnce
   *
   * @return void
   */
  public function testAnEmailCodeIsUsedOnce(): void
  {
    $this->kit->clear();
    self::assertTrue($this->storage->saveEmailCode($this->user, 'hash', $this->now->modify('+10 minutes'), $this->now));

    self::assertFalse($this->storage->useEmailCode($this->user, 'other', $this->now));
    self::assertFalse($this->storage->useEmailCode($this->user, 'hash', $this->now->modify('+10 minutes')), 'Expired.');
    self::assertTrue($this->storage->useEmailCode($this->user, 'hash', $this->now->modify('+599 seconds')));
    self::assertFalse($this->storage->useEmailCode($this->user, 'hash', $this->now));
  }

  /**
   * testARecentEmailCodeIsKept
   *
   * @return void
   */
  public function testARecentEmailCodeIsKept(): void
  {
    self::assertTrue($this->storage->saveEmailCode($this->user, 'first', $this->now->modify('+10 minutes'), $this->now->modify('+9 minutes')));
    self::assertFalse($this->storage->saveEmailCode($this->user, 'second', $this->now->modify('+11 minutes')->modify('-1 second'), $this->now->modify('+10 minutes')->modify('-1 second')));
    self::assertTrue($this->storage->useEmailCode($this->user, 'first', $this->now), 'The first code still works.');

    self::assertTrue($this->storage->saveEmailCode($this->user, 'third', $this->now->modify('+10 minutes'), $this->now->modify('+9 minutes')), 'No code left: a new one is saved at once.');
  }

  /**
   * testATotpStepNeverGoesBack
   *
   * @return void
   */
  public function testATotpStepNeverGoesBack(): void
  {
    $this->kit->clear();

    self::assertTrue($this->storage->useTotpStep($this->user, 100));
    self::assertFalse($this->storage->useTotpStep($this->user, 100));
    self::assertFalse($this->storage->useTotpStep($this->user, 99));
    self::assertTrue($this->storage->useTotpStep($this->user, 101));
  }

  /**
   * testARecoveryCodeIsUsedOnce
   *
   * @return void
   */
  public function testARecoveryCodeIsUsedOnce(): void
  {
    $this->storage->enable($this->user, 'totp', 'secret', ['one', 'two'], $this->now);
    $this->kit->clear();

    self::assertFalse($this->storage->useRecoveryCode($this->user, 'three'));
    self::assertTrue($this->storage->useRecoveryCode($this->user, 'one'));
    self::assertFalse($this->storage->useRecoveryCode($this->user, 'one'));
    self::assertSame(['two'], $this->reload()->getTwoFactorRecoveryCodes());
  }

  /**
   * testTheMethodIsReplacedThenRemoved
   *
   * @return void
   */
  public function testTheMethodIsReplacedThenRemoved(): void
  {
    $this->storage->savePendingSecret($this->user, 'pending');
    self::assertSame('pending', $this->user->getTwoFactorPendingSecret(), 'The entity is refreshed.');
    self::assertNull($this->user->getTwoFactorMethod());

    $this->storage->enable($this->user, 'totp', 'secret', ['one'], $this->now);
    $version = $this->user->getTrustedTokenVersion();
    self::assertSame('totp', $this->user->getTwoFactorMethod());
    self::assertSame('secret', $this->user->getTwoFactorSecret());
    self::assertNull($this->user->getTwoFactorPendingSecret());
    self::assertEquals($this->now, $this->user->getTwoFactorEnabledAt());
    self::assertGreaterThan(0, $version);

    $this->storage->enable($this->user, 'email', null, ['two'], $this->now);
    self::assertSame('email', $this->user->getTwoFactorMethod());
    self::assertNull($this->user->getTwoFactorSecret(), 'One method at a time.');
    self::assertSame(['two'], $this->user->getTwoFactorRecoveryCodes());
    self::assertNotSame($version, $this->user->getTrustedTokenVersion(), 'The trusted devices and the other sessions are forgotten.');

    $version = $this->user->getTrustedTokenVersion();
    $this->storage->disable($this->user);
    $user = $this->reload();
    self::assertNull($user->getTwoFactorMethod());
    self::assertNull($user->getTwoFactorEnabledAt());
    self::assertSame([], $user->getTwoFactorRecoveryCodes());
    self::assertNotSame($version, $user->getTrustedTokenVersion());
  }

  /**
   * testTheOtherUsersAreNotChanged
   *
   * @return void
   */
  public function testTheOtherUsersAreNotChanged(): void
  {
    $other = $this->kit->user('john@austral.dev');
    $this->storage->enable($this->user, 'totp', 'secret', [], $this->now);

    self::assertNull($other->getTwoFactorMethod());
    $this->kit->clear();
    self::assertNull($this->kit->users->retrieveUserById($other->getId())?->getTwoFactorMethod(), 'The row of the user only.');
  }

  /**
   * reserve
   *
   * @param string $now
   *
   * @return bool
   */
  private function reserve(string $now): bool
  {
    $date = new \DateTimeImmutable($now);

    return $this->storage->reserveAttempt($this->user, 2, $date, $date->modify('-15 minutes'));
  }

  /**
   * reload
   *
   * @return User
   */
  private function reload(): User
  {
    $this->kit->clear();
    $user = $this->kit->users->retrieveUserById($this->user->getId());
    self::assertInstanceOf(User::class, $user);

    return $user;
  }
}
