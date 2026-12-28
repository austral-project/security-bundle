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

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Security\UserScopes;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\User\InMemoryUser;

/**
 * The perimeter of the current user: the scopes of his groups that have the kind, nothing restricted otherwise.
 */
#[CoversClass(UserScopes::class)]
final class UserScopesTest extends TestCase
{
  public function testAUserWithoutScopeIsNotRestricted(): void
  {
    $user = $this->user(UserInterface::USER_TYPE_ADMIN, $this->group('editors'));

    self::assertNull($this->scopes($user)->get('domains'), 'As before the scopes: a group of roles only.');
  }

  public function testTheGroupsWithoutTheKindDoNotCount(): void
  {
    $user = $this->user(UserInterface::USER_TYPE_ADMIN, $this->group('editors'), $this->group('site-a', ['a-id']));
    self::assertSame(['a-id'], $this->scopes($user)->get('domains'), 'A group of roles only gives nothing more.');
    self::assertNull($this->scopes($user)->get('languages'), 'Another kind: not restricted.');

    $user->addGroup($this->group('site-b', ['b-id', 'a-id']));
    self::assertSame(['a-id', 'b-id'], $this->scopes($user)->get('domains'), 'The values of his groups, once each.');
  }

  public function testARootUserIsNotRestricted(): void
  {
    $user = $this->user(UserInterface::USER_TYPE_ROOT, $this->group('site-a', ['a-id']));

    self::assertNull($this->scopes($user)->get('domains'));
  }

  public function testWithoutUserOfSecurityBundle(): void
  {
    self::assertNull(new UserScopes(new TokenStorage())->get('domains'), 'No token.');

    $tokenStorage = new TokenStorage();
    $tokenStorage->setToken(new UsernamePasswordToken(new InMemoryUser('jane', null), 'main'));
    self::assertNull(new UserScopes($tokenStorage)->get('domains'), 'A user of another provider.');
  }

  public function testTheAnswerIsKeptUntilReset(): void
  {
    $group = $this->group('site-a', ['a-id']);
    $scopes = $this->scopes($this->user(UserInterface::USER_TYPE_ADMIN, $group));
    self::assertSame(['a-id'], $scopes->get('domains'));

    $group->setScope('domains', ['b-id']);
    self::assertSame(['a-id'], $scopes->get('domains'), 'Read once by request.');
    $scopes->reset();
    self::assertSame(['b-id'], $scopes->get('domains'), 'Worker: read again after kernel.reset.');
  }

  /**
   * @param list<string> $domains
   */
  private function group(string $name, array $domains = []): Group
  {
    $group = new Group();
    $group->setName($name);
    $group->setScope('domains', $domains);

    return $group;
  }

  private function user(string $type, Group ...$groups): User
  {
    $user = new User();
    $user->setUsername('jane')->setEmail('jane@austral.test')->setTypeUser($type);
    foreach ($groups as $group)
    {
      $user->addGroup($group);
    }

    return $user;
  }

  private function scopes(User $user): UserScopes
  {
    $tokenStorage = new TokenStorage();
    $tokenStorage->setToken(new UsernamePasswordToken($user, 'main', $user->getRoles()));

    return new UserScopes($tokenStorage);
  }
}
