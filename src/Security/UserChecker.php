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

namespace Austral\SecurityBundle\Security;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Symfony\Bundle\SecurityBundle\Security\FirewallMap;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAccountStatusException;
use Symfony\Component\Security\Core\Exception\DisabledException;
use Symfony\Component\Security\Core\User\UserCheckerInterface;
use Symfony\Component\Security\Core\User\UserInterface as SymfonyUserInterface;

/**
 * Austral User Checker: a disabled user cannot log in (password, login link, remember me), and a user who must log in with
 * his passkey (TwoFactorManager::isPasskeyRequired()) cannot log in otherwise.
 *
 * Set it on the firewalls: user_checker: austral.security.user_checker.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class UserChecker implements UserCheckerInterface
{
  /**
   * UserChecker constructor
   *
   * @param TwoFactorManager|null $twoFactor          Null without SchebTwoFactorBundle
   * @param RequestStack|null     $requestStack
   * @param FirewallMap|null      $firewallMap
   * @param list<string>          $versionedFirewalls Firewalls whose "remember me" cookies stop when a passkey is added
   *                                                  (PasskeyPass)
   */
  public function __construct(
    private readonly ?TwoFactorManager $twoFactor = null,
    private readonly ?RequestStack $requestStack = null,
    private readonly ?FirewallMap $firewallMap = null,
    private readonly array $versionedFirewalls = [],
  ) {
  }

  /**
   * @param SymfonyUserInterface $user
   *
   * @return void
   */
  public function checkPreAuth(SymfonyUserInterface $user): void
  {
    if ($user instanceof UserInterface && !$user->getIsActive())
    {
      $exception = new DisabledException('Account is disabled.');
      $exception->setUser($user);

      throw $exception;
    }
  }

  /**
   * After the password: someone who does not know it learns nothing about the passkeys of the user.
   *
   * @param SymfonyUserInterface $user
   * @param TokenInterface|null  $token
   *
   * @return void
   *
   * @throws CustomUserMessageAccountStatusException when the user must log in with his passkey
   */
  public function checkPostAuth(SymfonyUserInterface $user, ?TokenInterface $token = null): void
  {
    if (!$user instanceof UserInterface || null === $this->twoFactor)
    {
      return;
    }
    if ($this->isPasskeyExempt($user, $token) || !$this->twoFactor->isPasskeyRequired($user))
    {
      return;
    }
    $exception = new CustomUserMessageAccountStatusException('Log in with your passkey.');
    $exception->setUser($user);

    throw $exception;
  }

  /**
   * isPasskeyExempt
   *
   * @param UserInterface       $user
   * @param TokenInterface|null $token
   *
   * @return bool True when the login is accepted without asking whether the user has a passkey
   */
  private function isPasskeyExempt(UserInterface $user, ?TokenInterface $token): bool
  {
    // The login with a passkey
    if (true === $token?->hasAttribute(PasskeyAuthenticator::ATTRIBUTE))
    {
      return true;
    }
    // switch_user: the token is the one of the user who takes the identity of this one
    if (null !== $token && $token->getUserIdentifier() !== $user->getUserIdentifier())
    {
      return true;
    }
    // A cookie given by an accepted login: those given before the passkey no longer work on these firewalls
    if ($token instanceof RememberMeToken)
    {
      return \in_array($token->getFirewallName(), $this->versionedFirewalls, true);
    }
    // A firewall without session (access tokens) opens no page to this user
    $request = $this->requestStack?->getCurrentRequest();

    return null !== $request && true === $this->firewallMap?->getFirewallConfig($request)?->isStateless();
  }
}
