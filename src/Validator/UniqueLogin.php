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

namespace Austral\SecurityBundle\Validator;

use Symfony\Component\Validator\Attribute\HasNamedArguments;
use Symfony\Component\Validator\Constraint;

/**
 * Austral Unique Login.
 *
 * A username or an email that is not the id, the email or the username of another account, compared trimmed and case
 * insensitive: a login gives one account only. The user who has the value is given by $userId, or is the object validated
 * (constraint on a property of the user); without them, the value must belong to no account. The message is a translation
 * key of the domain "validators".
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
#[\Attribute(\Attribute::TARGET_PROPERTY | \Attribute::TARGET_METHOD | \Attribute::IS_REPEATABLE)]
final class UniqueLogin extends Constraint
{
  /**
   * @var string Message of a login used by another account
   */
  public string $message = 'errors.login.used';

  /**
   * @var string|null Id of the user who has the value
   */
  public ?string $userId = null;

  /**
   * UniqueLogin constructor
   *
   * @param string|null       $userId  Id of the user who has the value (a new user has its id already)
   * @param string|null       $message
   * @param list<string>|null $groups
   * @param mixed             $payload
   */
  #[HasNamedArguments]
  public function __construct(
    ?string $userId = null,
    ?string $message = null,
    ?array $groups = null,
    mixed $payload = null,
  ) {
    parent::__construct(null, $groups, $payload);
    $this->userId = $userId;
    $this->message = $message ?? $this->message;
  }
}
