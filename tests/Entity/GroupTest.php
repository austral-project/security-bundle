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

use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\TestCase;

/**
 * A group and the groups it inherits from.
 */
final class GroupTest extends TestCase
{
  public function testTheRolesOfTheParents(): void
  {
    $reader = $this->group('reader', 'ROLE_PAGES');
    $editor = $this->group('editor', 'ROLE_PAGES_EDIT', 'ROLE_PAGES')->addParent($reader);
    $nantes = $this->group('nantes', 'ROLE_PAGES_DELETE')->addParent($editor)->addParent($reader);

    self::assertSame(['ROLE_PAGES_DELETE', 'ROLE_PAGES_EDIT', 'ROLE_PAGES'], $nantes->getRolesArray());
    self::assertSame(['editor', 'reader'], $this->names($nantes->getAllParents()), 'Each one once.');
    self::assertCount(1, $nantes->getRoles(), 'The own roles only.');
    self::assertSame(['ROLE_PAGES'], $reader->getRolesArray(), 'A parent has nothing of its children.');

    $user = new User();
    $user->addGroup($nantes);
    self::assertEqualsCanonicalizing(['ROLE_USER_ACCESS', 'ROLE_PAGES', 'ROLE_PAGES_EDIT', 'ROLE_PAGES_DELETE'], $user->getRoles());

    $nantes->removeParent($editor);
    self::assertSame(['ROLE_PAGES_DELETE', 'ROLE_PAGES'], $nantes->getRolesArray());
  }

  public function testALoopIsRefused(): void
  {
    $first = $this->group('first');
    $second = $this->group('second')->addParent($first);
    $third = $this->group('third')->addParent($second);

    foreach ([$first, $second, $third] as $parent)
    {
      try
      {
        $first->addParent($parent);
        $refused = false;
      }
      catch (\LogicException)
      {
        $refused = true;
      }
      self::assertTrue($refused, $parent->getName());
      self::assertCount(0, $first->getParents());
    }
  }

  /**
   * Two saves at the same time can write a loop: it is read without end otherwise.
   */
  public function testALoopOfTheDatabaseIsRead(): void
  {
    $first = $this->group('first', 'ROLE_FIRST');
    $second = $this->group('second', 'ROLE_SECOND')->addParent($first);
    $first->getParents()->add($second);

    self::assertSame(['ROLE_FIRST', 'ROLE_SECOND'], $first->getRolesArray());
    self::assertSame(['first'], $this->names($second->getAllParents()));
  }

  public function testTheScopes(): void
  {
    $group = $this->group('site-a');
    self::assertSame([], $group->getScopes(), 'No scope by default: the users are not restricted.');
    self::assertSame([], $group->getScope('domains'));

    $group->setScope('domains', ['a-id', 'b-id', 'a-id', '', 12])->setScope('languages', ['en']);
    self::assertSame(['a-id', 'b-id', '12'], $group->getScope('domains'), 'Strings, once each, without empty value.');
    self::assertSame(['domains' => ['a-id', 'b-id', '12'], 'languages' => ['en']], $group->getScopes());

    $group->setScope('domains', []);
    self::assertSame(['languages' => ['en']], $group->getScopes(), 'Empty values remove the kind.');
    $group->setScope('languages', []);
    self::assertSame([], $group->getScopes());
  }

  private function group(string $name, string ...$roles): Group
  {
    $group = new Group();
    $group->setName($name);
    foreach ($roles as $role)
    {
      $group->addRole(new Role()->setRole($role));
    }

    return $group;
  }

  /**
   * @param list<GroupInterface> $groups
   *
   * @return list<string>
   */
  private function names(array $groups): array
  {
    return array_map(static fn (GroupInterface $group): string => $group->getName(), $groups);
  }
}
