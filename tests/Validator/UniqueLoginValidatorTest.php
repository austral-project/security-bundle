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

namespace Austral\SecurityBundle\Tests\Validator;

use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\Validator\UniqueLogin;
use Austral\SecurityBundle\Validator\UniqueLoginValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Validator\Constraints\NotBlank;
use Symfony\Component\Validator\ConstraintValidatorInterface;
use Symfony\Component\Validator\Exception\UnexpectedTypeException;
use Symfony\Component\Validator\Exception\UnexpectedValueException;
use Symfony\Component\Validator\Test\ConstraintValidatorTestCase;

/**
 * A username or an email gives one account only: it is not the id, the email or the username of another account, whatever
 * the case and the spaces around it. The values of the account itself are allowed.
 *
 * @extends ConstraintValidatorTestCase<UniqueLoginValidator>
 */
#[CoversClass(UniqueLoginValidator::class)]
#[CoversClass(UniqueLogin::class)]
final class UniqueLoginValidatorTest extends ConstraintValidatorTestCase
{
  private ?SecurityKit $kit = null;

  /**
   * The values of root: its email, its username and its id.
   *
   * @return iterable<string, array{string}>
   */
  public static function loginsOfRoot(): iterable
  {
    yield 'email of another account' => ['root@austral.dev'];
    yield 'username of another account' => ['root'];
    yield 'email in another case' => ['Root@Austral.DEV'];
    yield 'username in another case' => ['ROOT'];
    yield 'email with spaces' => ['  root@austral.dev '];
    yield 'id of another account' => ['__id__'];
  }

  /**
   * testTheLoginOfAnotherAccountIsRefused
   *
   * @param string $value
   *
   * @return void
   */
  #[DataProvider('loginsOfRoot')]
  public function testTheLoginOfAnotherAccountIsRefused(string $value): void
  {
    $root = $this->kit()->user('root@austral.dev', 'secret', 'root');
    $jane = $this->kit()->user('jane@austral.dev', 'secret', 'jane');
    $value = str_replace('__id__', $root->getId(), $value);

    $this->validator->validate($value, new UniqueLogin(userId: $jane->getId()));

    $this->buildViolation('errors.login.used')->assertRaised();
  }

  /**
   * testTheValuesOfTheAccountItselfAreAllowed
   * A user keeps his username and his email, and his username can be his email.
   *
   * @return void
   */
  public function testTheValuesOfTheAccountItselfAreAllowed(): void
  {
    $this->kit()->user('root@austral.dev', 'secret', 'root');
    $jane = $this->kit()->user('jane@austral.dev', 'secret', 'jane');

    foreach (['jane', 'jane@austral.dev', 'JANE@austral.dev', $jane->getId(), 'jane.doe', 'john@austral.dev'] as $value)
    {
      $this->validator->validate($value, new UniqueLogin(userId: $jane->getId()));
    }

    $this->assertNoViolation();
  }

  /**
   * testTheUserIsTheObjectValidated
   * Constraint on a property of the user: the user validated is the one who has the value.
   *
   * @return void
   */
  public function testTheUserIsTheObjectValidated(): void
  {
    $this->kit()->user('root@austral.dev', 'secret', 'root');
    $jane = $this->kit()->user('jane@austral.dev', 'secret', 'jane');
    $this->setObject($jane);

    $this->validator->validate('jane@austral.dev', new UniqueLogin());
    $this->assertNoViolation();

    $this->validator->validate('root', new UniqueLogin());
    $this->buildViolation('errors.login.used')->assertRaised();
  }

  /**
   * testWithoutUserTheValueBelongsToNobody
   * A new account of a form without user (registration): every login already used is refused.
   *
   * @return void
   */
  public function testWithoutUserTheValueBelongsToNobody(): void
  {
    $this->kit()->user('jane@austral.dev', 'secret', 'jane');

    $this->validator->validate('Jane', new UniqueLogin());

    $this->buildViolation('errors.login.used')->assertRaised();
  }

  /**
   * testAFreeValueIsAllowed
   *
   * @return void
   */
  public function testAFreeValueIsAllowed(): void
  {
    $this->kit()->user('jane@austral.dev', 'secret', 'jane');
    $user = new User();

    foreach ([null, '', 'john', 'john@austral.dev', 'jane.doe'] as $value)
    {
      $this->validator->validate($value, new UniqueLogin(userId: $user->getId()));
    }

    $this->assertNoViolation();
  }

  /**
   * testTheMessageCanBeChanged
   *
   * @return void
   */
  public function testTheMessageCanBeChanged(): void
  {
    $this->kit()->user('jane@austral.dev', 'secret', 'jane');

    $this->validator->validate('jane', new UniqueLogin(message: 'my.message'));

    $this->buildViolation('my.message')->assertRaised();
  }

  /**
   * testAValueThatIsNotAString
   *
   * @return void
   */
  public function testAValueThatIsNotAString(): void
  {
    $this->expectException(UnexpectedValueException::class);

    $this->validator->validate(12, new UniqueLogin());
  }

  /**
   * testAnotherConstraint
   *
   * @return void
   */
  public function testAnotherConstraint(): void
  {
    $this->expectException(UnexpectedTypeException::class);

    $this->validator->validate('jane', new NotBlank());
  }

  /**
   * {@inheritDoc}
   */
  protected function createValidator(): ConstraintValidatorInterface
  {
    return new UniqueLoginValidator($this->kit()->users);
  }

  /**
   * kit
   * Created before the validator, by setUp() of ConstraintValidatorTestCase.
   *
   * @return SecurityKit
   */
  private function kit(): SecurityKit
  {
    return $this->kit ??= new SecurityKit();
  }
}
