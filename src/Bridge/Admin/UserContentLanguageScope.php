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

namespace Austral\SecurityBundle\Bridge\Admin;

use Austral\AdminBundle\Module\ContentLanguageScopeInterface;
use Austral\SecurityBundle\Security\UserScopes;

/**
 * Austral User Content Language Scope.
 *
 * The languages of the content of the current user in the admin: the scope "languages" of his groups (UserScopes),
 * chosen in the form of a group (GroupFormListener). A user of no group with languages, or a root user, is not
 * restricted.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class UserContentLanguageScope implements ContentLanguageScopeInterface
{
  /**
   * Kind of the scopes of the groups (GroupInterface::getScope()).
   */
  public const string KIND = 'languages';

  /**
   * UserContentLanguageScope constructor
   *
   * @param UserScopes $userScopes
   */
  public function __construct(private readonly UserScopes $userScopes)
  {
  }

  /**
   * {@inheritDoc}
   */
  public function languages(): ?array
  {
    return $this->userScopes->get(self::KIND);
  }
}
