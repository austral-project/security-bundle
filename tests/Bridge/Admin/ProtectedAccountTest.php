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

use Austral\AdminBundle\Event\AdminEvents;
use Austral\AdminBundle\Event\FormAdminEvent;
use Austral\AdminBundle\Event\ListAdminEvent;
use Austral\FormBundle\Field\EntityField;
use Austral\FormBundle\Field\SelectField;
use Austral\FormBundle\Field\SwitchField;
use Austral\ListBundle\Column\ChoicesColumn;
use Austral\ListBundle\Column\SwitchColumn;
use Austral\SecurityBundle\Bridge\Admin\AdminUserAdmin;
use Austral\SecurityBundle\Bridge\Admin\GroupAdmin;
use Austral\SecurityBundle\Bridge\Admin\UserAdmin;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

/**
 * The account of a user who has a role the editor does not have ("power"), the groups and the roles that give it: hidden
 * actions and requests sent by hand. "simple" is an account with fewer rights than the editor. The modules "people",
 * "members" and "teams" of the application have "duplicate" or "delete all".
 */
final class ProtectedAccountTest extends AdminWebTestCase
{
  private const string POWER = 'ROLE_SECURITY_USERS_DELETE';
  private const string USERS = '/austral-admin/security/admin-users';
  private const string GROUPS = '/austral-admin/security/groups';
  private const string ROLES = '/austral-admin/security/roles';

  protected static function editorRoles(): array
  {
    return [
      'ROLE_SECURITY',
      'ROLE_SECURITY_ADMIN_USERS',
      'ROLE_SECURITY_ADMIN_USERS_EDIT',
      'ROLE_SECURITY_ADMIN_USERS_DELETE',
      'ROLE_SECURITY_ADMIN_USERS_CHANGE',
      'ROLE_SECURITY_USERS',
      'ROLE_SECURITY_USERS_CHANGE',
      'ROLE_SECURITY_GROUPS',
      'ROLE_SECURITY_GROUPS_EDIT',
      'ROLE_SECURITY_GROUPS_DELETE',
      'ROLE_SECURITY_ROLES',
      'ROLE_SECURITY_ROLES_EDIT',
      'ROLE_SECURITY_ROLES_DELETE',
      'ROLE_PEOPLE',
      'ROLE_PEOPLE_DUPLICATE',
      'ROLE_MEMBERS',
      'ROLE_MEMBERS_TRUNCATE',
      'ROLE_TEAMS',
      'ROLE_TEAMS_DUPLICATE',
      'ROLE_TEAMS_TRUNCATE',
    ];
  }

  protected static function adminConfig(): array
  {
    return ['modules' => [
      'people' => ['name' => 'People', 'class' => AdminUserAdmin::class, 'entity_manager' => 'austral.entity_manager.user'],
      'members' => ['name' => 'Members', 'class' => UserAdmin::class, 'entity_manager' => 'austral.entity_manager.user', 'truncate' => true],
      'teams' => ['name' => 'Teams', 'class' => GroupAdmin::class, 'entity_manager' => 'austral.entity_manager.group', 'truncate' => true],
    ]];
  }

  protected function setUp(): void
  {
    parent::setUp();
    $this->user('power', UserInterface::USER_TYPE_ADMIN)
      ->addSecurityRole($this->role('ROLE_SECURITY_ROLES'))
      ->addGroup($this->group('power', [self::POWER, 'ROLE_SECURITY_GROUPS']));
    $this->user('simple', UserInterface::USER_TYPE_ADMIN)->addSecurityRole($this->role('ROLE_SECURITY_ROLES'));
    $this->doctrine()->flush();
  }

  /**
   * testTheListHidesTheActions
   *
   * @return void
   */
  public function testTheListHidesTheActions(): void
  {
    $power = $this->findUser('power')->getId();
    $simple = $this->findUser('simple')->getId();
    foreach (['editor' => 0, 'root' => 1] as $current => $count)
    {
      $this->login($current);
      $html = $this->html(self::USERS);
      self::assertStringContainsString("{$power}/edit", $html, 'The account is still opened.');
      foreach (['delete', 'toggle/isActive'] as $action)
      {
        self::assertSame($count, (int) str_contains($html, "{$power}/{$action}"), "{$current} {$action}");
        self::assertStringContainsString("{$simple}/{$action}", $html, $current);
      }
      self::assertSame($count, (int) str_contains($this->html('/austral-admin/people'), "{$power}/duplicate"), $current);
    }
  }

  /**
   * testTheActionsSentByHandAreRefused
   *
   * @return void
   */
  public function testTheActionsSentByHandAreRefused(): void
  {
    $this->login('editor');
    $power = $this->findUser('power')->getId();
    $simple = $this->findUser('simple')->getId();
    $token = $this->csrfToken();
    foreach ([self::USERS."/{$power}/toggle/isActive?value=0", self::USERS."/{$power}/delete", "/austral-admin/people/{$power}/duplicate"] as $url)
    {
      $this->client->request('POST', $url, ['_token' => $token]);
      self::assertResponseStatusCodeSame(403, $url);
    }
    $this->assertPowerIsKept();

    $this->client->request('POST', self::USERS."/{$simple}/toggle/isActive?value=0", ['_token' => $token]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertFalse($this->findUser('simple')->getIsActive());
    $this->client->request('POST', self::USERS."/{$simple}/delete", ['_token' => $token]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertNull($this->doctrine()->getRepository(User::class)->find($simple));
  }

  /**
   * testDeleteAllIsRefused
   *
   * @return void
   */
  public function testDeleteAllIsRefused(): void
  {
    $this->user('member', UserInterface::USER_TYPE_USER)->addSecurityRole($this->role(self::POWER));
    $this->user('other', UserInterface::USER_TYPE_USER);
    $this->doctrine()->flush();
    $this->login('editor');
    $token = $this->csrfToken();
    foreach (['members', 'teams'] as $module)
    {
      $this->client->request('POST', "/austral-admin/{$module}/delete-all", ['_token' => $token]);
      self::assertResponseStatusCodeSame(403, $module);
      $this->assertPowerIsKept();
    }
    self::assertContains(self::POWER, $this->findUser('member')->getRoles());
    $this->findUser('other');

    // Without this role, every user of the module is deleted
    $member = $this->findUser('member');
    $member->removeSecurityRole($this->role(self::POWER));
    $this->doctrine()->flush();
    $this->client->request('POST', '/austral-admin/members/delete-all', ['_token' => $token]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame([], $this->doctrine()->getRepository(User::class)->findBy(['typeUser' => UserInterface::USER_TYPE_USER]));
  }

  /**
   * testARootUserChangesTheAccount
   *
   * @return void
   */
  public function testARootUserChangesTheAccount(): void
  {
    $this->login('root');
    $token = $this->csrfToken();
    $power = $this->findUser('power')->getId();
    $values = $this->client->request('GET', $this->editUrl('power'))->filter('form[name="form"]')->form()->getPhpValues();
    self::assertArrayHasKey('isActive', $values['form']);
    self::assertArrayHasKey('typeUser', $values['form']);
    unset($values['form']['groups']);
    $this->client->request('POST', $this->editUrl('power'), $values);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertNotContains(self::POWER, $this->findUser('power')->getRoles());

    $this->client->request('POST', self::USERS."/{$power}/toggle/isActive?value=0", ['_token' => $token]);
    self::assertResponseRedirects();
    $this->client->request('POST', self::USERS."/{$power}/delete", ['_token' => $token]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertNull($this->doctrine()->getRepository(User::class)->find($power));
  }

  /**
   * testTheFormHasNoFieldOfTheRights
   * The fields sent by hand are refused, the others are saved.
   *
   * @return void
   */
  public function testTheFormHasNoFieldOfTheRights(): void
  {
    $this->login('editor');
    $url = $this->editUrl('power');
    $values = $this->client->request('GET', $url)->filter('form[name="form"]')->form()->getPhpValues();
    $values['form']['firstname'] = 'Changed';
    self::assertCount(0, $this->client->getCrawler()->filter('#form-fieldset-permissions'), 'No empty fieldset.');
    $fields = [
      'isActive' => '0',
      'typeUser' => UserInterface::USER_TYPE_ADMIN,
      'securityRoles' => [$this->role('ROLE_SECURITY')->getId()],
      'groups' => [],
    ];
    foreach ($fields as $field => $value)
    {
      self::assertArrayNotHasKey($field, $values['form']);
      self::assertCount(0, $this->client->request('GET', $url)->filter("[name^=\"form[{$field}]\"]"), $field);
      if ([] !== $value)
      {
        $sent = $values;
        $sent['form'][$field] = $value;
        $this->client->request('POST', $url, $sent);
        self::assertResponseStatusCodeSame(422, $field);
        $this->assertPowerIsKept();
      }
    }

    $this->client->request('POST', $url, $values);
    self::assertResponseRedirects();
    $this->assertPowerIsKept();
    self::assertSame('Changed', $this->findUser('power')->getFirstname());
  }

  /**
   * testTheRightsAreCheckedAgainBeforeTheSave
   * A listener of the application adds a field back.
   *
   * @param string $field
   *
   * @return void
   */
  #[DataProvider('rights')]
  public function testTheRightsAreCheckedAgainBeforeTheSave(string $field): void
  {
    $this->listen(AdminEvents::FORM_CONFIGURE, static function (FormAdminEvent $event) use ($field): void {
      $event->getMapper()->addFieldset('application')->add(match ($field)
      {
        'isActive' => SwitchField::create('isActive'),
        'typeUser' => SelectField::create('typeUser', ['user' => UserInterface::USER_TYPE_USER, 'admin' => UserInterface::USER_TYPE_ADMIN]),
        'securityRoles' => EntityField::create('securityRoles', Role::class, ['form_options' => ['multiple' => true, 'by_reference' => false]]),
        default => EntityField::create('groups', Group::class, ['form_options' => ['multiple' => true, 'by_reference' => false]]),
      });
    });
    $this->login('editor');
    $url = $this->editUrl('power');
    $values = $this->client->request('GET', $url)->filter('form[name="form"]')->form()->getPhpValues();
    $this->client->request('POST', $url, $values);
    self::assertResponseRedirects(null, null, 'Nothing changed.');

    match ($field)
    {
      'isActive', 'securityRoles' => $values['form'] = array_diff_key($values['form'], [$field => true]),
      'typeUser' => $values['form']['typeUser'] = UserInterface::USER_TYPE_USER,
      default => $values['form']['groups'][] = $this->group('other', ['ROLE_SECURITY'])->getId(),
    };
    $this->client->request('POST', $url, $values);
    // A type that is not one of the module is replaced by the type of the module
    self::assertResponseStatusCodeSame('typeUser' === $field ? 302 : 403);
    $this->assertPowerIsKept();
  }

  /**
   * testAnAdministratorDoesNotGiveHimselfTheTypeRoot
   * Even with a field of the application that offers it.
   *
   * @return void
   */
  public function testAnAdministratorDoesNotGiveHimselfTheTypeRoot(): void
  {
    $this->listen(AdminEvents::FORM_CONFIGURE, static function (FormAdminEvent $event): void {
      $event->getMapper()->addFieldset('application')->add(SelectField::create('typeUser', ['admin' => UserInterface::USER_TYPE_ADMIN, 'root' => UserInterface::USER_TYPE_ROOT]));
    });
    $this->login('editor');
    $url = $this->editUrl('editor');
    $this->client->submit($this->client->request('GET', $url)->filter('form[name="form"]')->form(['form[typeUser]' => UserInterface::USER_TYPE_ROOT]));
    $this->doctrine()->clear();
    self::assertSame(UserInterface::USER_TYPE_ADMIN, $this->findUser('editor')->getTypeUser());
  }

  /**
   * rights
   *
   * @return iterable<string, array{string}>
   */
  public static function rights(): iterable
  {
    foreach (['isActive', 'typeUser', 'securityRoles', 'groups'] as $field)
    {
      yield $field => [$field];
    }
  }

  /**
   * testAColumnOfTheApplicationIsCheckedToo
   * Columns changed from the list, without the option "granted" of the bundle.
   *
   * @return void
   */
  public function testAColumnOfTheApplicationIsCheckedToo(): void
  {
    $this->listen(AdminEvents::LIST_CONFIGURE, static function (ListAdminEvent $event): void {
      $event->getMapper()
        ->remove('isActive')
        ->remove('typeUser')
        ->add(new SwitchColumn('isActive', $event->toggle('isActive')))
        ->add(new ChoicesColumn('typeUser', ['choices' => ['user' => 'User', 'admin' => 'Admin', 'root' => 'Root']] + $event->toggle('typeUser')));
    });
    $this->login('editor');
    $token = $this->csrfToken();
    $power = $this->findUser('power')->getId();
    foreach (['isActive?value=0', 'typeUser?value=user'] as $change)
    {
      $this->client->request('POST', self::USERS."/{$power}/toggle/{$change}", ['_token' => $token]);
      self::assertResponseStatusCodeSame(403, $change);
      $this->assertPowerIsKept();
    }
    foreach (['simple', 'editor'] as $username)
    {
      $this->client->request('POST', self::USERS."/{$this->findUser($username)->getId()}/toggle/typeUser?value=root", ['_token' => $token]);
      self::assertResponseStatusCodeSame(403, 'The type root is not given.');
      $this->doctrine()->clear();
      self::assertSame(UserInterface::USER_TYPE_ADMIN, $this->findUser($username)->getTypeUser());
    }
  }

  /**
   * testTheRoleOfTheTypeUserDoesNotProtect
   * ROLE_USER_ACCESS: an administrator does not have it and manages the users.
   *
   * @return void
   */
  public function testTheRoleOfTheTypeUserDoesNotProtect(): void
  {
    $member = $this->user('member', UserInterface::USER_TYPE_USER)->getId();
    $this->login('editor');
    $this->client->request('POST', "/austral-admin/security/users/{$member}/toggle/isActive?value=0", ['_token' => $this->csrfToken()]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertFalse($this->findUser('member')->getIsActive());
  }

  /**
   * testAGroupWithARoleHeDoesNotHaveIsProtected
   *
   * @return void
   */
  public function testAGroupWithARoleHeDoesNotHaveIsProtected(): void
  {
    $power = $this->findGroup('power')->getId();
    $other = $this->group('other', ['ROLE_SECURITY'])->getId();
    $member = $this->group('member', [UserInterface::ROLE_USER_ACCESS])->getId();
    $this->login('editor');
    $html = $this->html(self::GROUPS);
    self::assertStringNotContainsString("{$power}/delete", $html);
    self::assertStringContainsString("{$other}/delete", $html);
    self::assertStringContainsString("{$member}/delete", $html, 'The exception of ROLE_USER_ACCESS.');
    self::assertStringNotContainsString("{$power}/duplicate", $this->html('/austral-admin/teams'));

    $token = $this->csrfToken();
    foreach ([self::GROUPS."/{$power}/delete", "/austral-admin/teams/{$power}/duplicate"] as $url)
    {
      $this->client->request('POST', $url, ['_token' => $token]);
      self::assertResponseStatusCodeSame(403, $url);
    }
    $this->client->request('POST', self::GROUPS."/{$other}/delete", ['_token' => $token]);
    self::assertResponseRedirects();
    $this->assertPowerIsKept();
    self::assertNull($this->doctrine()->getRepository(Group::class)->find($other));

    // No switch: its name is changed, not its roles
    $url = self::GROUPS."/{$power}/edit";
    $crawler = $this->client->request('GET', $url);
    self::assertCount(0, $crawler->filter('input[name^="form[ROLE_"]'));
    $values = $crawler->filter('form[name="form"]')->form(['form[name]' => 'Renamed'])->getPhpValues();
    $this->client->request('POST', $url, $values);
    self::assertResponseRedirects();
    $this->assertPowerIsKept();
    self::assertSame('Renamed', $this->findGroup('power')->getName());
    $values['form']['ROLE_SECURITY_ROLES'] = '1';
    $this->client->request('POST', $url, $values);
    self::assertResponseStatusCodeSame(422);
    $this->assertPowerIsKept();
  }

  /**
   * testTheRolesOfAGroupAreCheckedAgainBeforeTheSave
   *
   * @return void
   */
  public function testTheRolesOfAGroupAreCheckedAgainBeforeTheSave(): void
  {
    $this->listen(AdminEvents::FORM_CONFIGURE, static function (FormAdminEvent $event): void {
      $event->getMapper()->addFieldset('application')
        ->add(EntityField::create('roles', Role::class, ['form_options' => ['multiple' => true, 'by_reference' => false]]));
    });
    $this->login('editor');
    $url = self::GROUPS."/{$this->findGroup('power')->getId()}/edit";
    $values = $this->client->request('GET', $url)->filter('form[name="form"]')->form()->getPhpValues();
    $values['form']['roles'] = [$this->role(self::POWER)->getId()];
    $this->client->request('POST', $url, $values);
    self::assertResponseStatusCodeSame(403);
    $this->assertPowerIsKept();
  }

  /**
   * testARoleHeDoesNotHaveIsNotDeleted
   *
   * @return void
   */
  public function testARoleHeDoesNotHaveIsNotDeleted(): void
  {
    $power = $this->role(self::POWER)->getId();
    $own = $this->role('ROLE_PEOPLE')->getId();
    $this->login('editor');
    $html = $this->html(self::ROLES);
    self::assertStringNotContainsString("{$power}/delete", $html);
    self::assertStringContainsString("{$own}/delete", $html);
    $this->client->request('POST', self::ROLES."/{$power}/delete", ['_token' => $this->csrfToken()]);
    self::assertResponseStatusCodeSame(403);
    $this->assertPowerIsKept();

    $this->login('root');
    $this->client->request('POST', self::ROLES."/{$power}/delete", ['_token' => $this->csrfToken()]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertNull($this->doctrine()->getRepository(Role::class)->find($power));
  }

  /**
   * assertPowerIsKept
   * The account "power" as setUp() saved it.
   *
   * @return void
   */
  private function assertPowerIsKept(): void
  {
    $this->doctrine()->clear();
    $power = $this->findUser('power');
    self::assertTrue($power->getIsActive());
    self::assertSame(UserInterface::USER_TYPE_ADMIN, $power->getTypeUser());
    self::assertSame(['ROLE_SECURITY_ROLES'], $power->getSecurityRoles()->map(static fn (RoleInterface $role): string => $role->getRole())->toArray());
    self::assertSame(['power'], $power->getGroups()->map(static fn (GroupInterface $group): string => $group->getKeyname())->toArray());
    $roles = $this->findGroup('power')->getRolesArray();
    sort($roles);
    self::assertSame(['ROLE_SECURITY_GROUPS', self::POWER], $roles);
  }

  /**
   * findGroup
   *
   * @param string $keyname
   *
   * @return Group
   */
  private function findGroup(string $keyname): Group
  {
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['keyname' => $keyname]);
    self::assertInstanceOf(Group::class, $group);

    return $group;
  }

  /**
   * html
   *
   * @param string $url
   *
   * @return string
   */
  private function html(string $url): string
  {
    $this->client->request('GET', $url);
    self::assertResponseIsSuccessful($url);

    return $this->client->getInternalResponse()->getContent();
  }

  /**
   * listen
   *
   * @param string   $eventName
   * @param \Closure $listener
   *
   * @return void
   */
  private function listen(string $eventName, \Closure $listener): void
  {
    $dispatcher = static::getContainer()->get('event_dispatcher');
    self::assertInstanceOf(EventDispatcherInterface::class, $dispatcher);
    $dispatcher->addListener($eventName, $listener);
  }

  /**
   * editUrl
   *
   * @param string $username
   *
   * @return string
   */
  private function editUrl(string $username): string
  {
    return "/austral-admin/security/admin-users/{$this->findUser($username)->getId()}/edit";
  }
}
