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

namespace Austral\SecurityBundle\Tests\Entity;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;
use Doctrine\ORM\Mapping\Column;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class UserTest extends TestCase
{
  public function testANewUser(): void
  {
    $user = new User();

    self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/', $user->getId());
    self::assertSame(UserInterface::USER_TYPE_USER, $user->getTypeUser());
    self::assertTrue($user->isUser());
    self::assertFalse($user->getIsActive());
    self::assertSame(UserInterface::USER_INTERFACE_AUTO, $user->getInterfaceTheme());
    self::assertSame($user->getId(), $user->getUserIdentifier(), 'The id identifies the user.');
  }

  /**
   * The column accepts a locale with its script and its region (zh_Hant_TW), as the translations.
   *
   * @return void
   */
  public function testTheLengthOfTheLanguage(): void
  {
    $attributes = new \ReflectionProperty(User::class, 'language')->getAttributes(Column::class);

    self::assertCount(1, $attributes);
    self::assertSame(20, $attributes[0]->newInstance()->length);
  }

  public function testTheInitialsOfTheUser(): void
  {
    $user = new User();
    self::assertSame('', $user->getInitial(), 'No firstname nor lastname.');

    $user->setFirstname('élodie');
    self::assertSame('É', $user->getInitial(), 'A multibyte letter, in uppercase.');

    $user->setLastname(' martin');
    self::assertSame('ÉM', $user->getInitial());
  }

  public function testTheRoleOfTheTypeOfUser(): void
  {
    $user = new User();
    self::assertSame([UserInterface::ROLE_USER_ACCESS], $user->getRoles());

    $user->setTypeUser(UserInterface::USER_TYPE_ADMIN);
    self::assertTrue($user->isAdmin());
    self::assertSame([UserInterface::ROLE_ADMIN_ACCESS], $user->getRoles());

    $user->setTypeUser(UserInterface::USER_TYPE_ROOT);
    self::assertTrue($user->isSuperAdmin());
    self::assertSame([UserInterface::ROLE_ROOT], $user->getRoles());
  }

  public function testAnUnknownTypeOfUser(): void
  {
    $this->expectException(\InvalidArgumentException::class);
    $this->expectExceptionMessage('Unknown type of user "god".');
    new User()->setTypeUser('god');
  }

  public function testTheRolesOfTheUserAndOfItsGroups(): void
  {
    $edit = new Role()->setRole('ROLE_EDIT')->setName('Edit');
    $publish = new Role()->setRole('ROLE_PUBLISH')->setName('Publish');
    $editors = new Group()->setKeyname('editors')->setName('Editors');
    $editors->addRole($edit)->addRole($publish);

    $user = new User();
    $user->addSecurityRole($edit)->addGroup($editors);

    self::assertSame([UserInterface::ROLE_USER_ACCESS, 'ROLE_EDIT', 'ROLE_PUBLISH'], $user->getRoles(), 'Each role once.');
    self::assertSame(['ROLE_EDIT', 'ROLE_PUBLISH'], $editors->getRolesArray());
  }

  public function testTheAssociationsAreSyncedBothWays(): void
  {
    $role = new Role()->setRole('ROLE_EDIT')->setName('Edit');
    $group = new Group()->setKeyname('editors')->setName('Editors');
    $user = new User();

    $user->addSecurityRole($role)->addSecurityRole($role)->addGroup($group);
    self::assertCount(1, $user->getSecurityRoles());
    self::assertTrue($role->getUsers()->contains($user));
    self::assertTrue($group->getUsers()->contains($user));

    $group->addRole($role);
    self::assertTrue($role->getGroups()->contains($group));

    $user->removeSecurityRole($role)->removeGroup($group);
    $group->removeRole($role);
    self::assertCount(0, $role->getUsers());
    self::assertCount(0, $group->getUsers());
    self::assertCount(0, $role->getGroups());
    self::assertSame([UserInterface::ROLE_USER_ACCESS], $user->getRoles());
  }

  public function testTheName(): void
  {
    $user = new User()->setEmail('jane@austral.dev');
    self::assertSame('jane@austral.dev', (string) $user);

    $user->setFirstname('Jane')->setLastname('Doe');
    self::assertSame('Doe Jane', (string) $user);
  }

  public function testTheSessionKeepsNeitherThePasswordNorTheResetToken(): void
  {
    $user = $this->user();
    $user->setPasswordReset('selector', 'hash', new \DateTimeImmutable('+1 hour'));

    $serialized = serialize($user);
    self::assertStringNotContainsString('$2y$hash', $serialized);
    self::assertStringNotContainsString('selector', $serialized);

    $fromSession = unserialize($serialized);
    self::assertInstanceOf(User::class, $fromSession);
    self::assertSame($user->getId(), $fromSession->getId());
    self::assertSame($user->getId(), $fromSession->getUserIdentifier());
    self::assertSame('jane', $fromSession->getUsername());
    self::assertSame('jane@austral.dev', $fromSession->getEmail());
    self::assertSame(UserInterface::USER_TYPE_ADMIN, $fromSession->getTypeUser());
    self::assertTrue($fromSession->getIsActive());
    self::assertSame('', $fromSession->getPassword(), 'The hash is not in the session.');
  }

  public function testTheUserOfTheSessionIsTheUserOfTheDatabase(): void
  {
    $user = $this->user();
    $fromSession = unserialize(serialize($user));
    self::assertInstanceOf(User::class, $fromSession);

    self::assertTrue($fromSession->isEqualTo($user));
    self::assertFalse($fromSession->isEqualTo(new User()), 'Another user.');
  }

  public function testTheUserIsLoggedOutWhenItsPasswordChanges(): void
  {
    $user = $this->user();
    $fromSession = unserialize(serialize($user));
    self::assertInstanceOf(User::class, $fromSession);

    $user->setPassword('$2y$other');
    self::assertFalse($fromSession->isEqualTo($user));
  }

  public function testTheUserIsLoggedOutWhenItIsDisabled(): void
  {
    $user = $this->user();
    $fromSession = unserialize(serialize($user));
    self::assertInstanceOf(User::class, $fromSession);

    $user->setIsActive(false);
    self::assertFalse($fromSession->isEqualTo($user));
  }

  /**
   * The session identifies the user by its id: its username is only what it types to log in.
   */
  public function testTheSessionIsKeptWhenTheUsernameChanges(): void
  {
    $user = $this->user();
    $fromSession = unserialize(serialize($user));
    self::assertInstanceOf(User::class, $fromSession);

    $user->setUsername('john');
    self::assertTrue($fromSession->isEqualTo($user));
  }

  public function testThePasswordReset(): void
  {
    $user = new User();
    $expiresAt = new \DateTimeImmutable('+1 hour');
    $user->setPasswordReset('selector', 'hash', $expiresAt);

    self::assertSame('selector', $user->getPasswordResetSelector());
    self::assertSame('hash', $user->getPasswordResetHash());
    self::assertSame($expiresAt, $user->getPasswordResetExpiresAt());

    $user->clearPasswordReset();
    self::assertNull($user->getPasswordResetSelector());
    self::assertNull($user->getPasswordResetHash());
    self::assertNull($user->getPasswordResetExpiresAt());
  }

  /**
   * testTheSessionKeepsOnlyTheVersionOfTheTwoFactorAuthentication
   *
   * @return void
   */
  public function testTheSessionKeepsOnlyTheVersionOfTheTwoFactorAuthentication(): void
  {
    $user = $this->twoFactorUser(new SecurityKit());
    self::assertSame('totp', $user->getTwoFactorMethod());
    self::assertSame('encrypted-pending', $user->getTwoFactorPendingSecret());

    $serialized = serialize($user);
    foreach (['totp', 'encrypted-secret', 'encrypted-pending', 'recovery-fingerprint', 'email-fingerprint'] as $value)
    {
      self::assertStringNotContainsString($value, $serialized);
    }
    $fromSession = unserialize($serialized);
    self::assertInstanceOf(User::class, $fromSession);
    self::assertNull($fromSession->getTwoFactorMethod());
    self::assertNull($fromSession->getTwoFactorSecret());
    self::assertNull($fromSession->getTwoFactorEnabledAt());
    self::assertSame([], $fromSession->getTwoFactorRecoveryCodes());
    self::assertSame($user->getTrustedTokenVersion(), $fromSession->getTrustedTokenVersion());
  }

  /**
   * testTheOtherSessionsAreClosedWhenTheTwoFactorMethodChanges
   *
   * @return void
   */
  public function testTheOtherSessionsAreClosedWhenTheTwoFactorMethodChanges(): void
  {
    $kit = new SecurityKit();
    $storage = new TwoFactorStorage($kit->users);
    $user = $kit->user();
    foreach ([
      static fn () => $storage->enable($user, 'totp', 'encrypted-secret', [], new \DateTimeImmutable()),
      static fn () => $storage->enable($user, 'email', null, [], new \DateTimeImmutable()),
      static fn () => $storage->disable($user),
    ] as $change)
    {
      $fromSession = unserialize(serialize($user));
      self::assertInstanceOf(User::class, $fromSession);
      self::assertTrue($fromSession->isEqualTo($user));
      $change();
      self::assertFalse($fromSession->isEqualTo($user));
    }
  }

  /**
   * testACodeDoesNotLogTheUserOut
   *
   * @return void
   */
  public function testACodeDoesNotLogTheUserOut(): void
  {
    $kit = new SecurityKit();
    $storage = new TwoFactorStorage($kit->users);
    $user = $this->twoFactorUser($kit);
    $fromSession = unserialize(serialize($user));
    self::assertInstanceOf(User::class, $fromSession);

    $storage->useTotpStep($user, 2);
    $storage->clearAttempts($user);
    $storage->useRecoveryCode($user, 'recovery-fingerprint');
    $storage->savePendingSecret($user, 'other');
    self::assertTrue($fromSession->isEqualTo($user));
  }

  /**
   * testASessionOpenedBeforeTheTwoFactorColumnsIsKept
   *
   * @return void
   */
  public function testASessionOpenedBeforeTheTwoFactorColumnsIsKept(): void
  {
    $user = $this->user();
    $data = $user->__serialize();
    unset($data['twoFactorVersion']);
    $fromSession = new User();
    $fromSession->__unserialize($data);

    self::assertTrue($fromSession->isEqualTo($user));
  }

  /**
   * testTheUserIsLoggedOutWhenItsRolesChange
   *
   * @return void
   */
  public function testTheUserIsLoggedOutWhenItsRolesChange(): void
  {
    $edit = new Role()->setRole('ROLE_EDIT')->setName('Edit');
    $publish = new Role()->setRole('ROLE_PUBLISH')->setName('Publish');
    $editors = new Group()->setKeyname('editors')->setName('Editors');
    $editors->addRole($publish);
    foreach ([
      'role' => static fn (User $user) => $user->removeSecurityRole($edit),
      'group' => static fn (User $user) => $user->removeGroup($editors),
      'role of the group' => static fn () => $editors->removeRole($publish),
      'type' => static fn (User $user) => $user->setTypeUser(UserInterface::USER_TYPE_USER),
    ] as $name => $change)
    {
      $user = $this->user();
      $user->addSecurityRole($edit)->addGroup($editors);
      $fromSession = unserialize(serialize($user));
      self::assertInstanceOf(User::class, $fromSession);
      self::assertTrue($fromSession->isEqualTo($user), $name);
      $change($user);
      self::assertFalse($fromSession->isEqualTo($user), $name);
    }
  }

  /**
   * testTheOrderOfTheRolesDoesNotLogTheUserOut
   *
   * @return void
   */
  public function testTheOrderOfTheRolesDoesNotLogTheUserOut(): void
  {
    $edit = new Role()->setRole('ROLE_EDIT')->setName('Edit');
    $publish = new Role()->setRole('ROLE_PUBLISH')->setName('Publish');
    $user = $this->user();
    $user->addSecurityRole($edit)->addSecurityRole($publish);
    $fromSession = unserialize(serialize($user));
    self::assertInstanceOf(User::class, $fromSession);

    $user->removeSecurityRole($edit)->addSecurityRole($edit);
    self::assertTrue($fromSession->isEqualTo($user));
  }

  /**
   * testASessionOpenedBeforeTheRolesWereKept
   *
   * @return void
   */
  public function testASessionOpenedBeforeTheRolesWereKept(): void
  {
    $user = $this->user();
    $data = $user->__serialize();
    unset($data['roles']);
    $fromSession = new User();
    $fromSession->__unserialize($data);
    self::assertTrue($fromSession->isEqualTo($user), 'A user without role nor group stays logged in.');

    $user->addSecurityRole(new Role()->setRole('ROLE_EDIT')->setName('Edit'));
    self::assertFalse($fromSession->isEqualTo($user), 'The rights of the session are unknown: he logs in again.');
  }

  /**
   * twoFactorUser
   * A user with every two-factor column, written by the storage (the entity has no setter).
   *
   * @param SecurityKit $kit
   *
   * @return User
   */
  private function twoFactorUser(SecurityKit $kit): User
  {
    $user = $kit->user();
    $storage = new TwoFactorStorage($kit->users);
    $now = new \DateTimeImmutable();
    $storage->enable($user, 'totp', 'encrypted-secret', ['recovery-fingerprint'], $now);
    $storage->savePendingSecret($user, 'encrypted-pending');
    $storage->saveEmailCode($user, 'email-fingerprint', $now->modify('+10 minutes'), $now);
    $storage->reserveAttempt($user, 5, $now, $now->modify('-15 minutes'));
    $storage->useTotpStep($user, 1);

    return $user;
  }

  /**
   * Colors of the avatar: a hexadecimal color only, it is written in a <style> of the administration.
   *
   * @return iterable<string, array{string|null, string|null}>
   */
  public static function avatarColors(): iterable
  {
    yield 'six digits' => ['#6FA8DC', '#6FA8DC'];
    yield 'three digits' => ['#abc', '#abc'];
    yield 'null' => [null, null];
    yield 'empty' => ['', null];
    yield 'name of a color' => ['red', null];
    yield 'without #' => ['6FA8DC', null];
    yield 'four digits' => ['#abcd', null];
    yield 'eight digits' => ['#6FA8DCFF', null];
    yield 'not hexadecimal' => ['#ggg', null];
    yield 'rgb()' => ['rgb(0, 0, 0)', null];
    yield 'line feed at the end' => ["#abc\n", null];
    yield 'CSS injection' => ['red;} body{background:url(https://evil.test/x)}', null];
    yield 'end of the style' => ['#abc</style><script>alert(1)</script>', null];
  }

  /**
   * testTheAvatarColorIsAHexadecimalColor
   *
   * @param string|null $color
   * @param string|null $expected
   *
   * @return void
   */
  #[DataProvider('avatarColors')]
  public function testTheAvatarColorIsAHexadecimalColor(?string $color, ?string $expected): void
  {
    self::assertSame($expected, new User()->setAvatarColor($color)->getAvatarColor());
  }

  /**
   * testAnAvatarColorSavedBeforeTheCheckIsNotGiven
   * Doctrine writes the property without the setter.
   *
   * @return void
   */
  public function testAnAvatarColorSavedBeforeTheCheckIsNotGiven(): void
  {
    $user = new User();
    new \ReflectionProperty(User::class, 'avatarColor')->setValue($user, 'red;} body{display:none}');

    self::assertNull($user->getAvatarColor());
  }

  private function user(): User
  {
    $user = new User();
    $user->setUsername('jane')->setEmail('jane@austral.dev')->setPassword('$2y$hash')->setIsActive(true)->setTypeUser(UserInterface::USER_TYPE_ADMIN);

    return $user;
  }
}
