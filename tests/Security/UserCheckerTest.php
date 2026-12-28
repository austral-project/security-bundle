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

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Security\PasskeyAuthenticator;
use Austral\SecurityBundle\Security\UserChecker;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAccountStatusException;
use Symfony\Component\Security\Core\Exception\DisabledException;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class UserCheckerTest extends TestCase
{
  public function testAnActiveUserLogsIn(): void
  {
    $this->expectNotToPerformAssertions();
    $checker = new UserChecker();
    $user = new User()->setIsActive(true);

    $checker->checkPreAuth($user);
    $checker->checkPostAuth($user);
    $checker->checkPreAuth(new InMemoryUser('jane', null, [], false));
  }

  public function testADisabledUserDoesNotLogIn(): void
  {
    $user = new User()->setIsActive(false);
    try
    {
      new UserChecker()->checkPreAuth($user);
      self::fail('DisabledException expected.');
    }
    catch (DisabledException $exception)
    {
      self::assertSame($user, $exception->getUser());
    }
  }

  /**
   * passkeyCases
   *
   * @return iterable<string, array{bool, bool, string|null, bool}>
   */
  public static function passkeyCases(): iterable
  {
    yield 'an obligation, a passkey, no method' => [true, true, null, true];
    yield 'a method that is no longer in the configuration' => [true, true, 'email', true];
    yield 'a method' => [true, true, 'totp', false];
    yield 'no passkey' => [true, false, null, false];
    yield 'no obligation' => [false, true, null, false];
  }

  /**
   * testAUserWhoMustLogInWithHisPasskey
   * The logins with a session, a "remember me" cookie or an impersonation: PasskeyLoginTest.
   *
   * @param bool        $required
   * @param bool        $passkey
   * @param string|null $method
   * @param bool        $refused
   *
   * @return void
   */
  #[DataProvider('passkeyCases')]
  public function testAUserWhoMustLogInWithHisPasskey(bool $required, bool $passkey, ?string $method, bool $refused): void
  {
    $kit = new SecurityKit();
    $clock = new MockClock('2026-12-28 10:00:00');
    $user = $kit->user('jane@austral.test');
    if ($passkey)
    {
      $kit->passkey($user);
    }
    if (null !== $method)
    {
      new TwoFactorStorage($kit->users)->enable($user, $method, null, [], $clock->now());
    }
    $checker = new UserChecker($kit->twoFactor($clock, [
      'methods' => [TwoFactorManager::METHOD_TOTP],
      'requiredRoles' => $required ? [UserInterface::ROLE_USER_ACCESS] : [],
      'passkeys' => $kit->passkeys,
    ]));

    $checker->checkPreAuth($user);
    $token = new UsernamePasswordToken($user, 'main', $user->getRoles());
    foreach ([null, $token] as $given)
    {
      try
      {
        $checker->checkPostAuth($user, $given);
        self::assertFalse($refused);
      }
      catch (CustomUserMessageAccountStatusException $exception)
      {
        self::assertTrue($refused);
        self::assertSame('Log in with your passkey.', $exception->getMessageKey());
        self::assertSame($user, $exception->getUser());
      }
    }
    $token->setAttribute(PasskeyAuthenticator::ATTRIBUTE, true);
    $checker->checkPostAuth($user, $token);
  }

  /**
   * testTheCookiesThatDoNotStopWithThePasskeyAreRefused
   *
   * @return void
   */
  public function testTheCookiesThatDoNotStopWithThePasskeyAreRefused(): void
  {
    $kit = new SecurityKit();
    $user = $kit->user('jane@austral.test');
    $twoFactor = $kit->twoFactor(new MockClock(), ['requiredRoles' => [UserInterface::ROLE_USER_ACCESS], 'passkeys' => $kit->passkeys]);
    $checker = new UserChecker($twoFactor, versionedFirewalls: ['main']);
    $checker->checkPostAuth($user, new RememberMeToken($user, 'other'));
    $kit->passkey($user);
    $checker->checkPostAuth($user, new RememberMeToken($user, 'main'));

    $this->expectException(CustomUserMessageAccountStatusException::class);
    $checker->checkPostAuth($user, new RememberMeToken($user, 'other'));
  }
}
