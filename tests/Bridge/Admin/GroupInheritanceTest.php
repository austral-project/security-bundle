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

namespace Austral\SecurityBundle\Tests\Bridge\Admin;

use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Symfony\Component\DomCrawler\Crawler;

/**
 * Groups that inherit from other groups, in the module of the groups: as an editor who is not root.
 */
final class GroupInheritanceTest extends AdminWebTestCase
{
  protected static function editorRoles(): array
  {
    return [
      'ROLE_SECURITY',
      'ROLE_SECURITY_ADMIN_USERS',
      'ROLE_SECURITY_ADMIN_USERS_EDIT',
      'ROLE_SECURITY_GROUPS',
      'ROLE_SECURITY_GROUPS_EDIT',
      'ROLE_SECURITY_GROUPS_CREATE',
      'ROLE_SECURITY_GROUPS_DUPLICATE',
      'ROLE_SECURITY_GROUPS_DELETE',
      'ROLE_SECURITY_ROLES',
      'ROLE_SECURITY_ROLES_EDIT',
    ];
  }

  public function testTheFormOfAGroup(): void
  {
    $base = $this->group('base', ['ROLE_SECURITY_ROLES']);
    $child = $this->group('child', ['ROLE_SECURITY_GROUPS']);
    $url = $this->url($child);
    $this->login('editor');

    $this->save($url, ['parents' => [$base->getId()], 'isShareable' => '1']);
    self::assertResponseRedirects();
    $child = $this->find('child');
    self::assertSame(['base'], $this->parents($child));
    self::assertTrue($child->getIsShareable());
    self::assertSame(['ROLE_SECURITY_GROUPS', 'ROLE_SECURITY_ROLES'], $child->getRolesArray());

    $crawler = $this->client->request('GET', $url);
    $inherited = $crawler->filter('input[name="form[ROLE_SECURITY_ROLES]"]');
    self::assertNotNull($inherited->attr('checked'));
    self::assertNotNull($inherited->attr('disabled'));
    self::assertStringContainsString('Inherited from: base', $crawler->filter('main')->text());
    self::assertNull($crawler->filter('input[name="form[ROLE_SECURITY_GROUPS]"]')->attr('disabled'));

    // Sent by hand, then saved again: the inherited role is never written on the child
    $this->save($url, ['name' => 'Child', 'ROLE_SECURITY_ROLES' => '1']);
    self::assertCount(1, $this->find('child')->getRoles());

    $this->save($url, ['parents' => null]);
    self::assertResponseRedirects();
    self::assertSame(['ROLE_SECURITY_GROUPS'], $this->find('child')->getRolesArray());
  }

  public function testANewGroupWithAParent(): void
  {
    $base = $this->group('base', ['ROLE_SECURITY_ROLES']);
    $this->login('editor');

    $this->save('/austral-admin/security/groups/new', ['name' => 'Created', 'parents' => [$base->getId()]]);

    self::assertResponseRedirects();
    self::assertSame(['base'], $this->parents($this->find('created')));
  }

  public function testTheGroupsOffered(): void
  {
    $top = $this->group('top', []);
    $middle = $this->group('middle', []);
    $middle->addParent($top);
    $this->group('bottom', [])->addParent($middle);
    $this->group('power', ['ROLE_SECURITY_USERS_DELETE']);
    $this->group('power-child', [])->addParent($this->find('power', false));
    $this->doctrine()->flush();
    $this->login('editor');

    self::assertEqualsCanonicalizing(['editors'], $this->offered($top), 'Neither itself, nor its children, nor the roles he does not have.');
    self::assertEqualsCanonicalizing(['editors', 'top'], $this->offered($middle));

    foreach (['middle', 'top', 'power', 'power-child'] as $keyname)
    {
      $this->save($this->url($top), ['parents' => [$this->find($keyname)->getId()]]);
      self::assertResponseStatusCodeSame(422, $keyname);
    }
    self::assertSame([], $this->parents($this->find('top')));

    $this->login('root');
    self::assertEqualsCanonicalizing(['editors', 'power', 'power-child'], $this->offered($top));
  }

  /**
   * The roles that come from a parent protect the group, its users and its use as his own roles do.
   */
  public function testAGroupWithARoleInheritedIsProtected(): void
  {
    $power = $this->group('power', ['ROLE_SECURITY_USERS_DELETE']);
    $child = $this->group('child', ['ROLE_SECURITY_ROLES']);
    $child->addParent($power);
    $admin = $this->findUser('admin');
    $this->doctrine()->flush();
    $url = $this->url($child);
    $this->login('editor');

    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter('[name^="form[parents]"], [name^="form[ROLE_"]'));
    $token = $this->csrfToken();
    foreach (['delete', 'duplicate'] as $action)
    {
      $this->client->request('POST', "/austral-admin/security/groups/{$child->getId()}/{$action}", ['_token' => $token]);
      self::assertResponseStatusCodeSame(403, $action);
    }
    $crawler = $this->client->request('GET', "/austral-admin/security/admin-users/{$admin->getId()}/edit");
    $groups = $crawler->filter('[name^="form[groups]"] option')->each(static fn (Crawler $option): string => $option->text());
    self::assertNotContains('child', $groups, 'The group is not given.');

    $this->findUser('admin')->addGroup($this->find('child', false));
    $this->doctrine()->flush();
    $crawler = $this->client->request('GET', "/austral-admin/security/admin-users/{$admin->getId()}/edit");
    self::assertCount(1, $crawler->filter('input[name="form[username]"][disabled]'), 'Nor the login of its user changed.');
  }

  /**
   * ROLE_USER_ACCESS does not protect a group, but is not given by a user who does not have it.
   */
  public function testTheRoleOfTheUsersIsNotGivenByAParent(): void
  {
    $front = $this->group('front', ['ROLE_USER_ACCESS']);
    $child = $this->group('child', []);
    $this->login('editor');

    self::assertNotContains('front', $this->offered($child));
    $this->save($this->url($child), ['parents' => [$front->getId()]]);
    self::assertResponseStatusCodeSame(422);
  }

  public function testTheCopyHasTheParents(): void
  {
    $base = $this->group('base', ['ROLE_SECURITY_ROLES']);
    $child = $this->group('child', ['ROLE_SECURITY_GROUPS'])->addParent($base);
    $this->doctrine()->flush();
    $this->login('editor');

    $this->client->request('POST', "/austral-admin/security/groups/{$child->getId()}/duplicate", ['_token' => $this->csrfToken()]);

    self::assertSame(1, preg_match('#/([^/]+)/edit$#', (string) $this->client->getResponse()->headers->get('Location'), $match));
    self::assertNotSame($child->getId(), $match[1]);
    $this->doctrine()->clear();
    $copy = $this->doctrine()->find(Group::class, $match[1]);
    self::assertInstanceOf(Group::class, $copy);
    self::assertSame(['base'], $this->parents($copy));
    self::assertCount(1, $copy->getRoles());
    self::assertSame(['base'], $this->parents($this->find('child')), 'The source keeps its own.');
  }

  public function testAParentDeleted(): void
  {
    $base = $this->group('base', ['ROLE_SECURITY_ROLES']);
    $this->group('child', ['ROLE_SECURITY_GROUPS'])->addParent($base);
    $this->doctrine()->flush();
    $this->login('editor');

    $this->client->request('POST', "/austral-admin/security/groups/{$base->getId()}/delete", ['_token' => $this->csrfToken()]);

    self::assertResponseRedirects();
    self::assertSame(['ROLE_SECURITY_GROUPS'], $this->find('child')->getRolesArray());
  }

  /**
   * The rights of the user come from the parents, and their change closes his session.
   */
  public function testTheRightsOfTheUser(): void
  {
    $admin = $this->findUser('admin');
    $top = $this->group('top', ['ROLE_SECURITY', 'ROLE_SECURITY_GROUPS']);
    $admin->addGroup($this->group('bottom', [])->addParent($this->group('middle', [])->addParent($top)));
    $this->doctrine()->flush();
    $this->login('admin');

    $this->client->request('GET', '/austral-admin/security/groups');
    self::assertResponseIsSuccessful();
    $this->client->request('GET', '/austral-admin/security/roles');
    self::assertResponseStatusCodeSame(403);

    $this->find('top')->addRole($this->role('ROLE_SECURITY_ROLES'));
    $this->doctrine()->flush();
    $this->doctrine()->clear();
    $this->client->request('GET', '/austral-admin/security/groups');
    self::assertResponseRedirects();
  }

  private function url(Group $group): string
  {
    return "/austral-admin/security/groups/{$group->getId()}/edit";
  }

  private function find(string $keyname, bool $clear = true): Group
  {
    if ($clear)
    {
      $this->doctrine()->clear();
    }
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['keyname' => $keyname]);
    self::assertInstanceOf(Group::class, $group);

    return $group;
  }

  /**
   * @return list<string>
   */
  private function parents(Group $group): array
  {
    return array_map(static fn ($parent): string => $parent->getKeyname(), array_values($group->getParents()->toArray()));
  }

  /**
   * @return list<string> Names of the groups offered as parents
   */
  private function offered(Group $group): array
  {
    $crawler = $this->client->request('GET', $this->url($group));
    self::assertResponseIsSuccessful();

    return array_values(array_map(strtolower(...), array_filter($crawler->filter('select[name="form[parents][]"] option')->each(static fn (Crawler $option): string => trim($option->text())))));
  }

  /**
   * @param array<string, mixed> $values Added to the values of the form, null to remove one
   */
  private function save(string $url, array $values): void
  {
    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    $form = $crawler->filter('form[name="form"]')->form();
    $data = $form->getPhpValues();
    $data['form'] = array_filter($values + $data['form'], static fn (mixed $value): bool => null !== $value);
    $this->client->request('POST', $form->getUri(), $data);
  }
}
