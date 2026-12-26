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

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\ConstraintValidator;
use Symfony\Component\Validator\Exception\UnexpectedTypeException;
use Symfony\Component\Validator\Exception\UnexpectedValueException;

/**
 * Austral Unique Login Validator.
 *
 * The value is refused when it is the id, the email or the username of another account (UserRepository::
 * retrieveLoginConflict()). The violation does not tell which account has it.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class UniqueLoginValidator extends ConstraintValidator
{
  /**
   * UniqueLoginValidator constructor
   *
   * @param UserEntityManagerInterface $users
   */
  public function __construct(private readonly UserEntityManagerInterface $users)
  {
  }

  /**
   * {@inheritDoc}
   *
   * @throws UnexpectedTypeException  when the constraint is not UniqueLogin
   * @throws UnexpectedValueException when the value is not a string
   */
  public function validate(mixed $value, Constraint $constraint): void
  {
    if (!$constraint instanceof UniqueLogin)
    {
      throw new UnexpectedTypeException($constraint, UniqueLogin::class);
    }
    if (null === $value || '' === $value)
    {
      return;
    }
    if (!\is_string($value))
    {
      throw new UnexpectedValueException($value, 'string');
    }
    $object = $this->context->getObject();
    $userId = $constraint->userId ?? ($object instanceof UserInterface ? $object->getId() : '');
    if (null !== $this->users->retrieveLoginConflict($value, $userId))
    {
      $this->context->buildViolation($constraint->message)->addViolation();
    }
  }
}
