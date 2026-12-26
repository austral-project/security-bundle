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

namespace Austral\SecurityBundle\Profiler;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Symfony\Component\Security\Core\Authentication\Token\AbstractToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * Austral Profiler Token Storage.
 *
 * The token storage read by the web debug toolbar and the profiler of Symfony, and by nothing else
 * (ProfilerTokenStoragePass): they show the identifier of the user, which is his id. The token is a copy, whose user is
 * identified by his username; the token of the request does not change.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class ProfilerTokenStorage implements TokenStorageInterface
{
  /**
   * ProfilerTokenStorage constructor
   *
   * @param TokenStorageInterface $tokenStorage
   */
  public function __construct(private readonly TokenStorageInterface $tokenStorage)
  {
  }

  /**
   * {@inheritDoc}
   */
  public function getToken(): ?TokenInterface
  {
    $token = $this->tokenStorage->getToken();
    $user = $token?->getUser();
    if (!$token instanceof AbstractToken || !$user instanceof UserInterface || '' === $user->getUsername())
    {
      return $token;
    }
    $copy = clone $token;
    $copy->setUser(new InMemoryUser($user->getUsername(), null, $token->getRoleNames()));

    return $copy;
  }

  /**
   * {@inheritDoc}
   */
  public function setToken(?TokenInterface $token): void
  {
    $this->tokenStorage->setToken($token);
  }
}
