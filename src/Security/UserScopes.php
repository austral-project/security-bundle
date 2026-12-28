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
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Austral User Scopes.
 *
 * Perimeter of the current user, by kind (e.g. "domains" of domain-bundle): the values of the scopes of his groups that
 * have this kind (GroupInterface::getScopes()). A group without this kind does not count, it gives nothing more: a user
 * in a group "Editors" (roles only) and a group "Site A" (domains: A) is restricted to A. When none of his groups has
 * this kind, or for a root user or a user who is not a user of security-bundle, the user is not restricted (null).
 * The groups of the user only, not their parents (the parents give their roles).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class UserScopes implements ResetInterface
{
  /**
   * Answers already read, by identifier of the user and kind.
   *
   * @var array<string, array<string, list<string>|null>>
   */
  private array $scopes = [];

  /**
   * UserScopes constructor
   *
   * @param TokenStorageInterface $tokenStorage
   */
  public function __construct(private readonly TokenStorageInterface $tokenStorage)
  {
  }

  /**
   * get
   *
   * @param string $kind E.g. "domains"
   *
   * @return list<string>|null The values allowed to the current user, null when he is not restricted
   */
  public function get(string $kind): ?array
  {
    $user = $this->tokenStorage->getToken()?->getUser();
    if (!$user instanceof UserInterface || $user->isSuperAdmin())
    {
      return null;
    }
    $identifier = $user->getUserIdentifier();
    if (!\array_key_exists($kind, $this->scopes[$identifier] ?? []))
    {
      $this->scopes[$identifier][$kind] = $this->forUser($user, $kind);
    }

    return $this->scopes[$identifier][$kind];
  }

  /**
   * forUser
   *
   * @param UserInterface $user
   * @param string        $kind
   *
   * @return list<string>|null
   */
  public function forUser(UserInterface $user, string $kind): ?array
  {
    if ($user->isSuperAdmin())
    {
      return null;
    }
    $values = null;
    foreach ($user->getGroups() as $group)
    {
      if ([] !== $group->getScope($kind))
      {
        $values = [...($values ?? []), ...$group->getScope($kind)];
      }
    }

    return null === $values ? null : array_values(array_unique($values));
  }

  /**
   * {@inheritDoc}
   */
  public function reset(): void
  {
    $this->scopes = [];
  }
}
