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

use Austral\SecurityBundle\Listener\LoginListener;
use Austral\SecurityBundle\Security\UserProvider;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\SwitchUserToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Symfony\Component\Security\Http\Firewall\ContextListener;

/**
 * The session read by the firewall of Symfony: the roles are those of the login, a change closes the session.
 */
final class SessionTest extends TestCase
{
  private SecurityKit $kit;

  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
  }

  /**
   * testAnImpersonationIsKept
   *
   * @return void
   */
  public function testAnImpersonationIsKept(): void
  {
    [$jane, $john] = $this->users();

    $token = $this->nextRequest($this->impersonation($jane, $john));
    self::assertInstanceOf(SwitchUserToken::class, $token);
    self::assertSame('john@austral.dev', $token->getUserIdentifier());
    self::assertSame('jane@austral.dev', $token->getOriginalToken()->getUserIdentifier());
  }

  /**
   * testAnImpersonationIsClosedWhenTheRolesOfOneOfTheTwoUsersChange
   *
   * @return void
   */
  public function testAnImpersonationIsClosedWhenTheRolesOfOneOfTheTwoUsersChange(): void
  {
    foreach ([0, 1] as $changed)
    {
      $this->kit = new SecurityKit();
      $users = $this->users();
      $session = $this->impersonation(...$users);
      foreach ($users[$changed]->getSecurityRoles()->toArray() as $role)
      {
        $users[$changed]->removeSecurityRole($role);
      }
      $this->kit->users->flush();

      self::assertNull($this->nextRequest($session));
    }
  }

  public function testALoginAfterAChangeOfTheRolesInTheSameRequestKeepsTheSession(): void
  {
    [$user] = $this->users();
    $token = $this->nextRequest(serialize(new UsernamePasswordToken($user, 'main', $user->getRoles())));
    $user = $token?->getUser();
    self::assertInstanceOf(User::class, $user);
    $user->addSecurityRole($this->kit->role('ROLE_PREMIUM'));
    $this->kit->users->flush();

    $token = new UsernamePasswordToken($user, 'main', $user->getRoles());
    $passport = new SelfValidatingPassport(new UserBadge($user->getUserIdentifier(), static fn (): User => $user));
    $event = new LoginSuccessEvent($this->createStub(AuthenticatorInterface::class), $passport, $token, new Request(), null, 'main');
    new LoginListener()->onLoginSuccess($event);

    self::assertNotNull($this->nextRequest(serialize($token)));
  }

  /**
   * users
   *
   * @return array{User, User} Each one with a role
   */
  private function users(): array
  {
    $users = [$this->kit->user('jane@austral.dev'), $this->kit->user('john@austral.dev')];
    foreach (['ROLE_ALLOWED_TO_SWITCH', 'ROLE_EDIT'] as $index => $role)
    {
      $users[$index]->addSecurityRole($this->kit->role($role));
      $this->kit->users->updateUser($users[$index]);
    }

    return $users;
  }

  /**
   * impersonation
   *
   * @param User $user
   * @param User $impersonated
   *
   * @return string The session of the user who impersonates the other one
   */
  private function impersonation(User $user, User $impersonated): string
  {
    $original = new UsernamePasswordToken($user, 'main', $user->getRoles());

    return serialize(new SwitchUserToken($impersonated, 'main', $impersonated->getRoles(), $original));
  }

  /**
   * nextRequest
   *
   * @param string $token Token saved in the session
   *
   * @return TokenInterface|null Null when the user is logged out
   */
  private function nextRequest(string $token): ?TokenInterface
  {
    $this->kit->clear();
    $session = new Session(new MockArraySessionStorage());
    $session->set('_security_main', $token);
    $request = new Request();
    $request->setSession($session);
    $request->cookies->set($session->getName(), $session->getId());
    $tokenStorage = new TokenStorage();
    $listener = new ContextListener($tokenStorage, [new UserProvider($this->kit->users)], 'main');
    $listener->authenticate(new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST));

    return $tokenStorage->getToken();
  }
}
