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

namespace Austral\SecurityBundle\Security\Voter;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;

/**
 * Austral Root Voter: a root user (type "root") has all the rights.
 *
 * Except what tells how the user logged in (IS_AUTHENTICATED_*, IS_REMEMBERED, IS_IMPERSONATOR, PUBLIC_ACCESS): the
 * voters of Symfony answer, also for a root user. And except between the password and the two-factor code: the user is
 * known, but he has no right yet.
 *
 * With the default strategy of Symfony (affirmative), one granted vote wins over the denied ones. With the
 * strategies "consensus" or "unanimous", a voter that denies can still deny a root user.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class RootVoter implements VoterInterface
{
  private const array AUTHENTICATION_ATTRIBUTES = ['IS_REMEMBERED', 'IS_IMPERSONATOR', 'PUBLIC_ACCESS'];
  private const string AUTHENTICATION_PREFIX = 'IS_AUTHENTICATED';

  /**
   * @param TokenInterface $token
   * @param mixed          $subject
   * @param array<mixed>   $attributes
   * @param Vote|null      $vote
   *
   * @return int
   */
  public function vote(TokenInterface $token, mixed $subject, array $attributes, ?Vote $vote = null): int
  {
    $user = $token->getUser();
    if ($token instanceof TwoFactorTokenInterface || !$user instanceof UserInterface || !$user->isSuperAdmin())
    {
      return self::ACCESS_ABSTAIN;
    }
    foreach ($attributes as $attribute)
    {
      if (!$this->isAuthenticationAttribute($attribute))
      {
        $vote?->addReason('The user is root.');

        return self::ACCESS_GRANTED;
      }
    }

    return self::ACCESS_ABSTAIN;
  }

  /**
   * isAuthenticationAttribute
   *
   * @param mixed $attribute
   *
   * @return bool True when the attribute tells how the user logged in, not what he can do
   */
  private function isAuthenticationAttribute(mixed $attribute): bool
  {
    return \is_string($attribute) && (str_starts_with($attribute, self::AUTHENTICATION_PREFIX) || \in_array($attribute, self::AUTHENTICATION_ATTRIBUTES, true));
  }
}
