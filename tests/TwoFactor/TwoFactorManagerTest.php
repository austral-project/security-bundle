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

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\PasskeyEntityManager;
use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\Event\TwoFactorEmailCodeRequestedEvent;
use Austral\SecurityBundle\Event\TwoFactorEvent;
use Austral\SecurityBundle\Exception\InvalidTwoFactorCodeException;
use Austral\SecurityBundle\Exception\TooManyTwoFactorAttemptsException;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;

final class TwoFactorManagerTest extends TestCase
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
  private TwoFactorManager $manager;

  /**
   * @var User
   */
  private User $user;

  /**
   * @var list<TwoFactorEmailCodeRequestedEvent>
   */
  private array $sent = [];

  /**
   * Method and previous method of the TwoFactorEvent dispatched.
   *
   * @var list<array{string, string|null, string|null}>
   */
  private array $changes = [];

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->clock = new MockClock('2026-12-22 10:00:00');
    $this->manager = $this->kit->twoFactor($this->clock);
    $this->user = $this->kit->user();
    $this->kit->dispatcher->addListener(SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED, function (TwoFactorEmailCodeRequestedEvent $event): void {
      $this->sent[] = $event;
    });
    foreach ([SecurityEvents::TWO_FACTOR_ENABLED, SecurityEvents::TWO_FACTOR_DISABLED] as $name)
    {
      $this->kit->dispatcher->addListener($name, function (TwoFactorEvent $event) use ($name): void {
        $this->changes[] = [$name, $event->getMethod(), $event->getPreviousMethod()];
      });
    }
  }

  /**
   * testTheEmailNeedsAListenerThatSendsTheCodes
   *
   * @return void
   */
  public function testTheEmailNeedsAListenerThatSendsTheCodes(): void
  {
    self::assertSame(['totp', 'email'], $this->manager->getMethods());
    self::assertSame(['email'], $this->kit->twoFactor($this->clock, ['methods' => ['email']])->getMethods());

    $kit = new SecurityKit();
    $manager = $kit->twoFactor($this->clock);
    self::assertSame(['totp'], $manager->getMethods());

    $this->expectException(\InvalidArgumentException::class);
    $manager->startEmail($kit->user());
  }

  /**
   * testAMethodOutsideOfTheConfigurationIsRefused
   *
   * @return void
   */
  public function testAMethodOutsideOfTheConfigurationIsRefused(): void
  {
    $manager = $this->kit->twoFactor($this->clock, ['methods' => ['email']]);

    $this->expectException(\InvalidArgumentException::class);
    $this->expectExceptionMessage('The two-factor method "totp" is not available.');
    $manager->startTotp($this->user);
  }

  /**
   * testAnApplicationIsEnabledWithItsFirstCode
   *
   * @return void
   */
  public function testAnApplicationIsEnabledWithItsFirstCode(): void
  {
    $manager = $this->kit->twoFactor($this->clock, ['issuer' => 'My site: admin']);
    $setup = $manager->startTotp($this->user);

    self::assertStringStartsWith('otpauth://totp/', $setup->uri);
    self::assertStringContainsString("secret={$setup->secret}", $setup->uri);
    self::assertStringContainsString('My%20site%20%20admin', $setup->uri, 'No ":" of the issuer in the label.');
    self::assertStringNotContainsString($setup->secret, (string) $this->user->getTwoFactorPendingSecret(), 'Encrypted in the database.');
    self::assertSame($setup->secret, $manager->getPendingTotp($this->user)?->secret);
    self::assertNull($this->user->getTwoFactorMethod(), 'Not enabled before a valid code.');
    self::assertFalse($manager->verify($this->user, $this->kit->totp($setup->secret, $this->clock)));

    try
    {
      $manager->confirm($this->user, TwoFactorManager::METHOD_TOTP, $this->wrongCode($setup->secret));
      self::fail('A wrong code does not enable the method.');
    }
    catch (InvalidTwoFactorCodeException)
    {
      self::assertNull($this->user->getTwoFactorMethod());
    }

    $codes = $manager->confirm($this->user, TwoFactorManager::METHOD_TOTP, $this->kit->totp($setup->secret, $this->clock));
    self::assertSame('totp', $this->user->getTwoFactorMethod());
    self::assertNull($manager->getPendingTotp($this->user));
    self::assertCount(10, array_unique($codes));
    self::assertCount(10, $this->user->getTwoFactorRecoveryCodes());
    foreach ($codes as $code)
    {
      self::assertMatchesRegularExpression('/^[2-9A-HJKMNP-Z]{4}(-[2-9A-HJKMNP-Z]{4}){2}$/', $code);
      self::assertNotContains($code, $this->user->getTwoFactorRecoveryCodes(), 'Only the fingerprints are saved.');
    }
    self::assertSame([[SecurityEvents::TWO_FACTOR_ENABLED, 'totp', null]], $this->changes);
  }

  /**
   * testACodeOfAnApplicationIsUsedOnce
   *
   * @return void
   */
  public function testACodeOfAnApplicationIsUsedOnce(): void
  {
    [$secret] = $this->enableTotp();
    self::assertFalse($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)), 'The code that enabled the method.');

    $this->clock->sleep(30);
    $code = $this->kit->totp($secret, $this->clock);
    self::assertTrue($this->manager->verify($this->user, substr($code, 0, 3).' '.substr($code, 3)), 'With the space of the applications.');
    self::assertFalse($this->manager->verify($this->user, $code));
    $this->clock->sleep(30);
    self::assertFalse($this->manager->verify($this->user, $code), 'Still in the window, but used.');
  }

  /**
   * testTheClockOfThePhoneIsLate
   *
   * @return void
   */
  public function testTheClockOfThePhoneIsLate(): void
  {
    [$secret] = $this->enableTotp();
    $this->clock->sleep(300);

    self::assertFalse($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock, -60)));
    self::assertFalse($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock, 60)));
    self::assertTrue($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock, -30)));
    self::assertTrue($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock, 30)));
    self::assertFalse($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)), 'A later code was used.');
  }

  /**
   * testACodeByEmail
   *
   * @return void
   */
  public function testACodeByEmail(): void
  {
    $this->enableEmail();
    self::assertSame('email', $this->user->getTwoFactorMethod());
    self::assertNull($this->user->getTwoFactorSecret());

    self::assertTrue($this->manager->sendEmailCode($this->user));
    $event = $this->sent[1];
    self::assertSame($this->user, $event->getUser());
    self::assertMatchesRegularExpression('/^\d{6}$/', $event->getCode());
    self::assertEquals(new \DateTimeImmutable('2026-12-22 10:10:00'), $event->getExpiresAt());

    $this->clock->sleep(599);
    self::assertTrue($this->manager->verify($this->user, $event->getCode()));
    self::assertFalse($this->manager->verify($this->user, $event->getCode()), 'Used once.');
  }

  /**
   * testAnExpiredCodeByEmail
   *
   * @return void
   */
  public function testAnExpiredCodeByEmail(): void
  {
    $this->enableEmail();
    $this->manager->sendEmailCode($this->user);
    $this->clock->sleep(600);

    self::assertFalse($this->manager->verify($this->user, $this->sent[1]->getCode()));
  }

  /**
   * testACodeByEmailIsForThisEmail
   *
   * @return void
   */
  public function testACodeByEmailIsForThisEmail(): void
  {
    $this->enableEmail();
    $this->manager->sendEmailCode($this->user);
    $this->user->setEmail('other@austral.dev');
    $this->kit->users->updateUser($this->user);

    self::assertFalse($this->manager->verify($this->user, $this->sent[1]->getCode()));
  }

  /**
   * testANewCodeByEmailWaitsForTheInterval
   *
   * @return void
   */
  public function testANewCodeByEmailWaitsForTheInterval(): void
  {
    $this->enableEmail();
    self::assertTrue($this->manager->sendEmailCode($this->user));
    $this->clock->sleep(59);
    self::assertFalse($this->manager->sendEmailCode($this->user));
    self::assertCount(2, $this->sent, 'Nothing sent.');

    $this->clock->sleep(1);
    self::assertTrue($this->manager->sendEmailCode($this->user));
    if ($this->sent[1]->getCode() !== $this->sent[2]->getCode())
    {
      self::assertFalse($this->manager->verify($this->user, $this->sent[1]->getCode()), 'Replaced by the new one.');
    }
    self::assertTrue($this->manager->verify($this->user, $this->sent[2]->getCode()));
  }

  /**
   * testTheAttemptsAreThoseOfTheUser
   *
   * @return void
   */
  public function testTheAttemptsAreThoseOfTheUser(): void
  {
    [$secret, $codes] = $this->enableTotp();
    $this->clock->sleep(30);
    for ($i = 0; $i < 4; ++$i)
    {
      // A new login: the user is read again from the database
      $this->reload();
      self::assertFalse($this->manager->verify($this->user, $this->wrongCode($secret)));
    }
    self::assertFalse($this->manager->useRecoveryCode($this->user, '2222-2222-2222'), 'The recovery codes share the attempts.');

    foreach ([fn (): bool => $this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)), fn (): bool => $this->manager->useRecoveryCode($this->user, $codes[0])] as $try)
    {
      try
      {
        $try();
        self::fail('No attempt left, even with a valid code.');
      }
      catch (TooManyTwoFactorAttemptsException $exception)
      {
        self::assertSame(900, $exception->getInterval());
      }
    }

    $this->clock->sleep(900);
    self::assertTrue($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)), 'After the interval.');
  }

  /**
   * testAValidCodeGivesTheAttemptsBack
   *
   * @return void
   */
  public function testAValidCodeGivesTheAttemptsBack(): void
  {
    [$secret] = $this->enableTotp();
    for ($login = 0; $login < 3; ++$login)
    {
      $this->clock->sleep(30);
      for ($i = 0; $i < 4; ++$i)
      {
        self::assertFalse($this->manager->verify($this->user, $this->wrongCode($secret)));
      }
      self::assertTrue($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)));
    }
  }

  /**
   * testWhatIsNotACodeIsNotAnAttempt
   *
   * @return void
   */
  public function testWhatIsNotACodeIsNotAnAttempt(): void
  {
    [$secret] = $this->enableTotp();
    $this->clock->sleep(30);
    foreach (['', 'abcdef', '12345', '1234567', "12345\n", 'ABCD-EFGH-JKMN', '١٢٣٤٥٦'] as $code)
    {
      self::assertFalse($this->manager->verify($this->user, $code));
      self::assertFalse($this->manager->useRecoveryCode($this->user, '12345'));
    }

    self::assertTrue($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)));
  }

  /**
   * testTheRecoveryCodes
   *
   * @return void
   */
  public function testTheRecoveryCodes(): void
  {
    [, $codes] = $this->enableTotp();
    $other = $this->kit->user('john@austral.dev');
    self::assertFalse($this->manager->useRecoveryCode($other, $codes[0]), 'Another user, without method.');

    self::assertTrue($this->manager->useRecoveryCode($this->user, ' '.strtolower(str_replace('-', '', $codes[0]))), 'Typed without the dashes.');
    self::assertFalse($this->manager->useRecoveryCode($this->user, $codes[0]));
    self::assertCount(9, $this->user->getTwoFactorRecoveryCodes());

    $new = $this->manager->regenerateRecoveryCodes($this->user);
    self::assertCount(10, $new);
    self::assertFalse($this->manager->useRecoveryCode($this->user, $codes[1]), 'Replaced.');
    self::assertTrue($this->manager->useRecoveryCode($this->user, $new[1]));
  }

  /**
   * testTheRecoveryCodesNeedAMethod
   *
   * @return void
   */
  public function testTheRecoveryCodesNeedAMethod(): void
  {
    $this->expectException(\LogicException::class);
    $this->manager->regenerateRecoveryCodes($this->user);
  }

  /**
   * testOneMethodAtATime
   *
   * @return void
   */
  public function testOneMethodAtATime(): void
  {
    [$secret, $codes] = $this->enableTotp();
    $version = $this->user->getTrustedTokenVersion();
    $this->clock->sleep(30);

    self::assertTrue($this->manager->startEmail($this->user));
    self::assertSame('totp', $this->user->getTwoFactorMethod(), 'Kept until the code of the new method.');
    self::assertFalse($this->manager->verify($this->user, $this->sent[0]->getCode()), 'The code of the new method does not log in with the previous one.');

    $this->manager->confirm($this->user, TwoFactorManager::METHOD_EMAIL, $this->sent[0]->getCode());
    self::assertSame('email', $this->user->getTwoFactorMethod());
    self::assertNull($this->user->getTwoFactorSecret());
    self::assertNotSame($version, $this->user->getTrustedTokenVersion());
    self::assertFalse($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)), 'The application is forgotten.');
    self::assertFalse($this->manager->useRecoveryCode($this->user, $codes[0]), 'With its recovery codes.');
    self::assertSame([SecurityEvents::TWO_FACTOR_ENABLED, 'email', 'totp'], $this->changes[1]);
  }

  /**
   * testTheRequiredRoles
   *
   * @return void
   */
  public function testTheRequiredRoles(): void
  {
    $manager = $this->kit->twoFactor($this->clock, ['requiredRoles' => [UserInterface::ROLE_ADMIN_ACCESS]]);
    self::assertFalse($manager->isRequired($this->user));
    self::assertFalse($manager->isSetupRequired($this->user));
    self::assertFalse($this->manager->isRequired($this->user), 'Nobody by default.');

    foreach ([UserInterface::USER_TYPE_ADMIN, UserInterface::USER_TYPE_ROOT] as $type)
    {
      $this->user->setTypeUser($type);
      self::assertTrue($manager->isRequired($this->user), "{$type}, with the role hierarchy.");
      self::assertTrue($manager->isSetupRequired($this->user));
    }

    $this->kit->users->updateUser($this->user);
    $this->enableTotp();
    self::assertFalse($manager->isSetupRequired($this->user));
    self::assertTrue($manager->isRequired($this->user));
    try
    {
      $manager->disable($this->user);
      self::fail('A required method is not disabled by the user.');
    }
    catch (\LogicException)
    {
      self::assertSame('totp', $this->user->getTwoFactorMethod());
    }

    $manager->reset($this->user);
    self::assertNull($this->user->getTwoFactorMethod(), 'An administrator removes it.');
  }

  /**
   * testAMethodRemovedFromTheConfigurationIsReplaced
   *
   * @return void
   */
  public function testAMethodRemovedFromTheConfigurationIsReplaced(): void
  {
    $this->enableEmail();
    $options = ['methods' => ['totp'], 'requiredRoles' => [UserInterface::ROLE_USER_ACCESS]];

    self::assertTrue($this->kit->twoFactor($this->clock, $options)->isSetupRequired($this->user), 'He must enable another one.');
    self::assertFalse($this->kit->twoFactor($this->clock, ['methods' => ['email']] + $options)->isSetupRequired($this->user));
    self::assertFalse($this->kit->twoFactor($this->clock, ['requiredRoles' => []] + $options)->isSetupRequired($this->user));
  }

  /**
   * testDisable
   *
   * @return void
   */
  public function testDisable(): void
  {
    [$secret, $codes] = $this->enableTotp();
    $this->clock->sleep(30);
    $this->manager->disable($this->user);

    self::assertNull($this->user->getTwoFactorMethod());
    self::assertFalse($this->manager->verify($this->user, $this->kit->totp($secret, $this->clock)));
    self::assertFalse($this->manager->useRecoveryCode($this->user, $codes[0]));
    self::assertSame([SecurityEvents::TWO_FACTOR_DISABLED, null, 'totp'], $this->changes[1]);

    $this->manager->disable($this->user);
    self::assertCount(2, $this->changes, 'No event when nothing was enabled.');
  }

  /**
   * testAPasskeySatisfiesTheObligation
   *
   * @return void
   */
  public function testAPasskeySatisfiesTheObligation(): void
  {
    $manager = $this->kit->twoFactor($this->clock, ['requiredRoles' => [UserInterface::ROLE_USER_ACCESS], 'passkeys' => $this->kit->passkeys]);
    self::assertTrue($manager->isSetupRequired($this->user));
    self::assertFalse($manager->isPasskeyRequired($this->user));

    $passkey = $this->kit->passkey($this->user);
    self::assertFalse($manager->isSetupRequired($this->user));
    self::assertTrue($manager->isPasskeyRequired($this->user));
    self::assertFalse($this->manager->isPasskeyRequired($this->user), 'No obligation.');
    $withoutEntity = $this->kit->twoFactor($this->clock, ['requiredRoles' => [UserInterface::ROLE_USER_ACCESS]]);
    self::assertTrue($withoutEntity->isSetupRequired($this->user));
    self::assertFalse($withoutEntity->isPasskeyRequired($this->user));

    $this->enableTotp();
    self::assertFalse($manager->isSetupRequired($this->user));
    self::assertFalse($manager->isPasskeyRequired($this->user));

    $manager->reset($this->user);
    $this->kit->passkeys->delete($passkey);
    self::assertTrue($manager->isSetupRequired($this->user));
  }

  /**
   * testThePasskeysAreReadOnlyWhenTheyMatter
   *
   * @return void
   */
  public function testThePasskeysAreReadOnlyWhenTheyMatter(): void
  {
    $passkeys = $this->createMock(PasskeyEntityManager::class);
    $passkeys->expects(self::never())->method('hasPasskey');
    self::assertFalse($this->kit->twoFactor($this->clock, ['passkeys' => $passkeys])->isSetupRequired($this->user), 'No obligation.');

    $this->enableTotp();
    $manager = $this->kit->twoFactor($this->clock, ['requiredRoles' => [UserInterface::ROLE_USER_ACCESS], 'passkeys' => $passkeys]);
    self::assertFalse($manager->isSetupRequired($this->user), 'A method.');
    self::assertFalse($manager->isPasskeyRequired($this->user), 'A method.');
  }

  /**
   * enableTotp
   *
   * @return array{string, list<string>} Secret and recovery codes
   */
  private function enableTotp(): array
  {
    $secret = $this->manager->startTotp($this->user)->secret;

    return [$secret, $this->manager->confirm($this->user, TwoFactorManager::METHOD_TOTP, $this->kit->totp($secret, $this->clock))];
  }

  /**
   * enableEmail
   *
   * @return void
   */
  private function enableEmail(): void
  {
    $this->manager->startEmail($this->user);
    $this->manager->confirm($this->user, TwoFactorManager::METHOD_EMAIL, $this->sent[0]->getCode());
  }

  /**
   * wrongCode
   * A code that is none of those accepted now.
   *
   * @param string $secret
   *
   * @return string
   */
  private function wrongCode(string $secret): string
  {
    $valid = array_map(fn (int $offset): string => $this->kit->totp($secret, $this->clock, $offset), [-30, 0, 30]);

    return array_values(array_diff(['000000', '000001', '000002', '000003'], $valid))[0];
  }

  /**
   * reload
   *
   * @return void
   */
  private function reload(): void
  {
    $this->kit->clear();
    $user = $this->kit->users->retrieveUserById($this->user->getId());
    self::assertInstanceOf(User::class, $user);
    $this->user = $user;
  }
}
