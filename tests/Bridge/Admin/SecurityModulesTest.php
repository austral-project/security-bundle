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
use Austral\FormBundle\Field\PasswordField;
use Austral\FormBundle\Field\TextField;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Symfony\Component\DomCrawler\Field\ChoiceFormField;
use Symfony\Component\DomCrawler\Form;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

/**
 * The modules of the bridge, as an editor who manages the administrators, the groups and the roles without being
 * root (and without the module of the users).
 */
final class SecurityModulesTest extends AdminWebTestCase
{
  protected static function editorRoles(): array
  {
    return [
      'ROLE_SECURITY',
      'ROLE_SECURITY_ADMIN_USERS',
      'ROLE_SECURITY_ADMIN_USERS_EDIT',
      'ROLE_SECURITY_ADMIN_USERS_DELETE',
      'ROLE_SECURITY_ADMIN_USERS_CHANGE',
      'ROLE_SECURITY_GROUPS',
      'ROLE_SECURITY_GROUPS_EDIT',
      'ROLE_SECURITY_GROUPS_CREATE',
      'ROLE_SECURITY_ROLES',
      'ROLE_SECURITY_ROLES_EDIT',
    ];
  }

  public function testTheModulesOfTheBridge(): void
  {
    $this->login('root');
    $crawler = $this->client->request('GET', '/austral-admin/security');

    self::assertResponseIsSuccessful();
    $tiles = $crawler->filter('main a[href^="/austral-admin/security/"]')->each(static fn ($link): string => (string) $link->attr('href'));
    self::assertSame(['/austral-admin/security/admin-users', '/austral-admin/security/users', '/austral-admin/security/groups', '/austral-admin/security/roles'], $tiles);
    foreach ($tiles as $url)
    {
      $this->client->request('GET', $url);
      self::assertResponseIsSuccessful($url);
    }

    $this->client->request('GET', '/austral-admin/security/admin-users/export.csv');
    self::assertResponseIsSuccessful();
    self::assertStringContainsString('root@austral.dev', $this->client->getInternalResponse()->getContent());
  }

  public function testTheActionsOfTheDashboard(): void
  {
    $this->login('root');
    $crawler = $this->client->request('GET', '/austral-admin/');

    self::assertResponseIsSuccessful();
    $actions = $crawler->filter('.austral-admin-dashboard-block--actions a')->each(static fn ($link): array => [(string) $link->attr('href'), $link->filter('.entitled')->text()]);
    self::assertSame([
      ['/austral-admin/security/admin-users/new', 'Add an administrator'],
      ['/austral-admin/security/users/new', 'Add a user'],
    ], $actions, 'As in 3.1, for a user who can create them.');
    foreach ($actions as [$url])
    {
      $this->client->request('GET', $url);
      self::assertResponseIsSuccessful($url);
    }
  }

  public function testTheUsersModuleShowsTheUsersOnly(): void
  {
    $this->user('member', UserInterface::USER_TYPE_USER);
    $this->login('root');

    $crawler = $this->client->request('GET', '/austral-admin/security/users');
    self::assertResponseIsSuccessful();
    $list = $crawler->filter('tbody')->text();
    self::assertStringContainsString('member@austral.dev', $list);
    self::assertStringNotContainsString('admin@austral.dev', $list);

    $crawler = $this->client->request('GET', '/austral-admin/security/users/new');
    $this->client->submit($crawler->filter('form[name="form"]')->form([
      'form[username]' => 'created',
      'form[email]' => 'created@austral.dev',
      'form[plainPassword][first]' => 'Abcdefg1',
      'form[plainPassword][second]' => 'Abcdefg1',
    ]));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame(UserInterface::USER_TYPE_USER, $this->findUser('created')->getTypeUser());
  }

  public function testTheRootUsersAreHiddenFromTheOtherAdministrators(): void
  {
    $this->login('editor');
    $crawler = $this->client->request('GET', '/austral-admin/security/admin-users');
    self::assertResponseIsSuccessful();
    $list = $crawler->filter('tbody')->text();
    self::assertStringContainsString('admin@austral.dev', $list);
    self::assertStringNotContainsString('root@austral.dev', $list);

    $root = $this->findUser('root');
    $this->client->request('GET', "/austral-admin/security/admin-users/{$root->getId()}/edit");
    self::assertResponseStatusCodeSame(404);
    $this->client->request('GET', '/austral-admin/security/users');
    self::assertResponseStatusCodeSame(403, 'No role of the users module.');
  }

  public function testTheTypeRootIsNotGivenByAnAdministrator(): void
  {
    $this->login('editor');
    $admin = $this->findUser('admin');
    $crawler = $this->client->request('GET', "/austral-admin/security/admin-users/{$admin->getId()}/edit");
    self::assertResponseIsSuccessful();
    $options = $crawler->filter('select[name="form[typeUser]"] option')->each(static fn ($option): string => (string) $option->attr('value'));
    self::assertNotContains(UserInterface::USER_TYPE_ROOT, $options);

    $values = $crawler->filter('form[name="form"]')->form()->getPhpValues();
    $values['form']['typeUser'] = UserInterface::USER_TYPE_ROOT;
    $this->client->request('POST', "/austral-admin/security/admin-users/{$admin->getId()}/edit", $values);
    self::assertResponseStatusCodeSame(422, 'Not a choice of the field.');
    $this->doctrine()->clear();
    self::assertSame(UserInterface::USER_TYPE_ADMIN, $this->findUser('admin')->getTypeUser());
  }

  /**
   * testANewAdministratorHasTheTypeOfTheModule
   * The type "admin" is chosen when the form opens.
   *
   * @return void
   */
  public function testANewAdministratorHasTheTypeOfTheModule(): void
  {
    $this->login('root');
    $crawler = $this->client->request('GET', '/austral-admin/security/admin-users/new');
    self::assertResponseIsSuccessful();
    $selected = $crawler->filter('select[name="form[typeUser]"] option[selected]')->each(static fn ($option): string => (string) $option->attr('value'));
    self::assertSame([UserInterface::USER_TYPE_ADMIN], $selected);

    $this->client->submit($crawler->filter('form[name="form"]')->form($this->newAccount()));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame(UserInterface::USER_TYPE_ADMIN, $this->findUser('created')->getTypeUser());
  }

  /**
   * testTheAvatarOfAnAccountIsAddedAndEdited
   * Users and administrators: the picture and the color, when the account is added and when it is edited.
   *
   * @return void
   */
  public function testTheAvatarOfAnAccountIsAddedAndEdited(): void
  {
    $this->login('root');
    foreach (['users', 'admin-users'] as $module)
    {
      $crawler = $this->client->request('GET', "/austral-admin/security/{$module}/new");
      self::assertCount(1, $crawler->filter('input[type="file"][name="form[avatar]"]'), $module);
      $this->client->submit($crawler->filter('form[name="form"]')->form(['form[avatarColor]' => '#1c9152'] + $this->newAccount()));
      self::assertResponseRedirects();
      $this->doctrine()->clear();
      $user = $this->findUser('created');
      self::assertSame('#1c9152', $user->getAvatarColor(), $module);

      $crawler = $this->client->request('GET', "/austral-admin/security/{$module}/{$user->getId()}/edit");
      self::assertCount(1, $crawler->filter('input[type="file"][name="form[avatar]"]'), $module);
      $this->client->submit($crawler->filter('form[name="form"]')->form(['form[avatarColor]' => '#990000']));
      self::assertResponseRedirects();
      $this->doctrine()->clear();
      $user = $this->findUser('created');
      self::assertSame('#990000', $user->getAvatarColor(), $module);
      $this->doctrine()->remove($user);
      $this->doctrine()->flush();
    }
  }

  /**
   * testAnAdministratorWithoutTypeIsRefused
   * An empty type sent by hand: a message on the field, never an error of the server.
   *
   * @return void
   */
  public function testAnAdministratorWithoutTypeIsRefused(): void
  {
    $this->login('root');
    foreach (['/austral-admin/security/admin-users/new' => $this->newAccount(), $this->editUrl('admin') => []] as $url => $fields)
    {
      $crawler = $this->client->request('GET', $url);
      $values = $crawler->filter('form[name="form"]')->form($fields)->getPhpValues();
      $values['form']['typeUser'] = '';
      $crawler = $this->client->request('POST', $url, $values);
      self::assertResponseStatusCodeSame(422, $url);
      self::assertStringContainsString('This value is required', $crawler->filter('form[name="form"]')->text(), $url);
    }
    $this->doctrine()->clear();
    self::assertSame(UserInterface::USER_TYPE_ADMIN, $this->findUser('admin')->getTypeUser());
    self::assertNull($this->doctrine()->getRepository(User::class)->findOneBy(['username' => 'created']));
  }

  public function testNobodyDisablesOrDeletesHisOwnAccount(): void
  {
    $this->login('editor');
    $editor = $this->findUser('editor');
    $crawler = $this->client->request('GET', '/austral-admin/security/admin-users');
    $token = $this->csrfToken();
    self::assertCount(0, $crawler->filter("form[action=\"/austral-admin/security/admin-users/{$editor->getId()}/toggle/isActive?value=0\"]"));

    $this->client->request('POST', "/austral-admin/security/admin-users/{$editor->getId()}/toggle/isActive?value=0", ['_token' => $token]);
    self::assertResponseStatusCodeSame(403);
    $this->client->request('POST', "/austral-admin/security/admin-users/{$editor->getId()}/delete", ['_token' => $token]);
    self::assertResponseStatusCodeSame(403);
    $this->doctrine()->clear();
    self::assertTrue($this->findUser('editor')->getIsActive());

    $admin = $this->findUser('admin');
    $this->client->request('POST', "/austral-admin/security/admin-users/{$admin->getId()}/toggle/isActive?value=0", ['_token' => $token]);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertFalse($this->findUser('admin')->getIsActive(), 'Another account is disabled from the list.');
  }

  public function testAGroupTheAdministratorCannotGiveIsKept(): void
  {
    $power = $this->group('power', ['ROLE_SECURITY_USERS_DELETE']);
    $admin = $this->findUser('admin');
    $admin->addGroup($power);
    $this->doctrine()->flush();

    $this->login('editor');
    $crawler = $this->client->request('GET', "/austral-admin/security/admin-users/{$admin->getId()}/edit");
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter('input[name="form[groups][]"][value="'.$power->getId().'"]'), 'The group is not offered.');

    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[firstname]' => 'Changed']));
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    $admin = $this->findUser('admin');
    self::assertSame('Changed', $admin->getFirstname());
    self::assertSame(['power'], array_map(static fn ($group): string => $group->getKeyname(), $admin->getGroups()->toArray()), 'The group stays.');
  }

  /**
   * testAnAdministratorGivesTheRolesHeHas
   *
   * @return void
   */
  public function testAnAdministratorGivesTheRolesHeHas(): void
  {
    $given = $this->role('ROLE_SECURITY_ROLES');
    $power = $this->role('ROLE_SECURITY_USERS_DELETE');
    $this->login('editor');
    $url = $this->editUrl('admin');
    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    $offered = $crawler->filter('[name^="form[securityRoles]"] option')->each(static fn ($option): string => (string) $option->attr('value'));
    self::assertContains($given->getId(), $offered);
    self::assertNotContains($power->getId(), $offered);

    $values = $crawler->filter('form[name="form"]')->form()->getPhpValues();
    $values['form']['securityRoles'] = [$given->getId()];
    $this->client->request('POST', $url, $values);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    self::assertSame(['ROLE_ADMIN_ACCESS', 'ROLE_SECURITY_ROLES'], $this->findUser('admin')->getRoles());

    $values['form']['securityRoles'] = [$power->getId()];
    $this->client->request('POST', $url, $values);
    self::assertResponseStatusCodeSame(422, 'Not a choice of the field.');
  }

  /**
   * testARoleTheAdministratorCannotGiveIsKept
   * With this role, the account is protected: its roles are not in the form.
   *
   * @return void
   */
  public function testARoleTheAdministratorCannotGiveIsKept(): void
  {
    $admin = $this->findUser('admin');
    $admin->addSecurityRole($this->role('ROLE_SECURITY_USERS_DELETE'))->addSecurityRole($this->role('ROLE_SECURITY_ROLES'));
    $this->doctrine()->flush();

    $this->login('editor');
    $url = $this->editUrl('admin');
    $values = $this->client->request('GET', $url)->filter('form[name="form"]')->form(['form[firstname]' => 'Changed'])->getPhpValues();
    self::assertArrayNotHasKey('securityRoles', $values['form']);
    $this->client->request('POST', $url, $values);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    $admin = $this->findUser('admin');
    self::assertSame('Changed', $admin->getFirstname());
    $roles = $admin->getRoles();
    sort($roles);
    self::assertSame(['ROLE_ADMIN_ACCESS', 'ROLE_SECURITY_ROLES', 'ROLE_SECURITY_USERS_DELETE'], $roles);
  }

  /**
   * testTheLoginOfAUserWithMoreRightsIsNotChanged
   *
   * @return void
   */
  public function testTheLoginOfAUserWithMoreRightsIsNotChanged(): void
  {
    $admin = $this->findUser('admin');
    $admin->addGroup($this->group('power', ['ROLE_SECURITY_USERS_DELETE']));
    $this->doctrine()->flush();

    $this->login('editor');
    $url = $this->editUrl('admin');
    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    self::assertCount(2, $crawler->filter('input[name="form[username]"][disabled], input[name="form[email]"][disabled]'));
    self::assertCount(0, $crawler->filter('input[name^="form[plainPassword]"]'));

    // The fields sent by hand
    $values = $crawler->filter('form[name="form"]')->form()->getPhpValues();
    $values['form']['firstname'] = 'Changed';
    $values['form']['username'] = 'stolen';
    $values['form']['email'] = 'stolen@austral.dev';
    $this->client->request('POST', $url, $values);
    self::assertResponseRedirects();
    $values['form']['plainPassword'] = ['first' => 'Abcdefg1', 'second' => 'Abcdefg1'];
    $this->client->request('POST', $url, $values);
    self::assertResponseStatusCodeSame(422, 'No field for the password.');
    $this->doctrine()->clear();
    $admin = $this->findUser('admin');
    self::assertSame('Changed', $admin->getFirstname(), 'The other fields are saved.');
    self::assertSame('admin@austral.dev', $admin->getEmail());
    self::assertSame('secret', $admin->getPassword());
  }

  /**
   * testTheLoginIsCheckedAgainBeforeTheSave
   * A listener of the application adds the fields back.
   *
   * @return void
   */
  public function testTheLoginIsCheckedAgainBeforeTheSave(): void
  {
    $admin = $this->findUser('admin');
    $admin->addSecurityRole($this->role('ROLE_SECURITY_USERS_DELETE'));
    $this->doctrine()->flush();
    $dispatcher = static::getContainer()->get('event_dispatcher');
    self::assertInstanceOf(EventDispatcherInterface::class, $dispatcher);
    $dispatcher->addListener(AdminEvents::FORM_CONFIGURE, static function (FormAdminEvent $event): void {
      $event->getMapper()->addFieldset('password')
        ->add(TextField::create('username'))
        ->add(TextField::create('email'))
        ->add(PasswordField::create('plainPassword', ['auto_constraints' => false, 'repeat' => false]));
    });

    $url = $this->editUrl('admin');
    foreach (['email' => 'stolen@austral.dev', 'username' => 'stolen', 'plainPassword' => 'Abcdefg1'] as $field => $value)
    {
      $this->login('editor');
      $form = $this->client->request('GET', $url)->filter('form[name="form"]')->form(["form[{$field}]" => $value]);
      $this->client->submit($form);
      self::assertResponseStatusCodeSame(403, $field);
      $this->doctrine()->clear();
      $admin = $this->findUser('admin');
      self::assertSame(['admin@austral.dev', 'secret'], [$admin->getEmail(), $admin->getPassword()]);
    }
  }

  /**
   * testTheLoginOfAnotherUserIsChanged
   * By an administrator who has all his roles, and by a root user.
   *
   * @return void
   */
  public function testTheLoginOfAnotherUserIsChanged(): void
  {
    $this->findUser('admin')->addSecurityRole($this->role('ROLE_SECURITY_ROLES'));
    $this->doctrine()->flush();
    $url = $this->editUrl('admin');
    foreach (['editor' => 'first', 'root' => 'second'] as $current => $username)
    {
      if ('root' === $current)
      {
        $this->findUser('first')->addSecurityRole($this->role('ROLE_SECURITY_USERS_DELETE'));
        $this->doctrine()->flush();
      }
      $this->login($current);
      $form = $this->client->request('GET', $url)->filter('form[name="form"]')->form([
        'form[username]' => $username,
        'form[email]' => "{$username}@austral.dev",
        'form[plainPassword][first]' => 'Abcdefg1',
        'form[plainPassword][second]' => 'Abcdefg1',
      ]);
      $this->client->submit($form);
      self::assertResponseRedirects();
      $this->doctrine()->clear();
      self::assertSame("{$username}@austral.dev", $this->findUser($username)->getEmail());
      self::assertSame('Abcdefg1', $this->findUser($username)->getPassword());
    }
  }

  /**
   * testTheRightsRemovedCloseTheSession
   *
   * @return void
   */
  public function testTheRightsRemovedCloseTheSession(): void
  {
    foreach (['editor' => static function (User $user): void {
      foreach ($user->getGroups()->toArray() as $group)
      {
        $user->removeGroup($group);
      }
    }, 'root' => static function (User $user): void {
      $user->setTypeUser(UserInterface::USER_TYPE_USER);
    }] as $username => $change)
    {
      $this->login($username);
      foreach ([1, 2] as $_)
      {
        $this->client->request('GET', '/austral-admin/security/groups');
        self::assertResponseIsSuccessful();
      }
      $this->doctrine()->clear();
      $change($this->findUser($username));
      $this->doctrine()->flush();
      $this->doctrine()->clear();
      $this->client->request('GET', '/austral-admin/security/groups');
      self::assertResponseRedirects(null, 302, $username);
      self::assertStringEndsWith('/austral-admin/login', (string) $this->client->getResponse()->headers->get('Location'));
    }
  }

  /**
   * testARightHeRemovesFromHisOwnGroupClosesHisSession
   *
   * @return void
   */
  public function testARightHeRemovesFromHisOwnGroupClosesHisSession(): void
  {
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['keyname' => 'editors']);
    self::assertInstanceOf(Group::class, $group);
    $this->login('editor');
    $this->doctrine()->clear();
    $form = $this->client->request('GET', "/austral-admin/security/groups/{$group->getId()}/edit")->filter('form[name="form"]')->form();
    self::checkbox($form, 'form[ROLE_SECURITY_ROLES]')->untick();
    $this->doctrine()->clear();
    $this->client->submit($form);
    self::assertResponseRedirects();

    $this->doctrine()->clear();
    $this->client->request('GET', '/austral-admin/security/roles');
    self::assertStringEndsWith('/austral-admin/login', (string) $this->client->getResponse()->headers->get('Location'));
  }

  public function testTheGroupFormShowsTheRolesOfTheUserOnly(): void
  {
    $group = $this->group('team', ['ROLE_SECURITY_GROUPS']);
    $this->login('editor');

    $crawler = $this->client->request('GET', "/austral-admin/security/groups/{$group->getId()}/edit");
    self::assertResponseIsSuccessful();
    self::assertCount(1, $crawler->filter('input[name="form[ROLE_SECURITY_ROLES]"]'));
    self::assertCount(0, $crawler->filter('input[name="form[ROLE_SECURITY_USERS]"]'));
    self::assertCount(0, $crawler->filter('input[name="form[ROLE_SECURITY_USERS_DELETE]"]'));

    $form = $crawler->filter('form[name="form"]')->form();
    self::checkbox($form, 'form[ROLE_SECURITY_ROLES]')->tick();
    $this->client->submit($form);
    self::assertResponseRedirects();
    $this->doctrine()->clear();
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['keyname' => 'team']);
    self::assertInstanceOf(Group::class, $group);
    $roles = $group->getRolesArray();
    sort($roles);
    self::assertSame(['ROLE_SECURITY_GROUPS', 'ROLE_SECURITY_ROLES'], $roles);
  }

  public function testRootCreatesTheMissingRolesFromTheGroupForm(): void
  {
    $this->login('root');
    $crawler = $this->client->request('GET', '/austral-admin/security/groups/new');
    self::assertResponseIsSuccessful();
    $form = $crawler->filter('form[name="form"]')->form(['form[name]' => 'User managers']);
    self::checkbox($form, 'form[ROLE_SECURITY_USERS_EDIT]')->tick();
    self::checkbox($form, 'form[ROLE_SECURITY_USERS_DELETE]')->tick();
    $this->client->submit($form);
    self::assertResponseRedirects();

    $this->doctrine()->clear();
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['name' => 'User managers']);
    self::assertInstanceOf(Group::class, $group);
    self::assertSame('user_managers', $group->getKeyname());
    $roles = $group->getRolesArray();
    sort($roles);
    self::assertSame(['ROLE_SECURITY_USERS_DELETE', 'ROLE_SECURITY_USERS_EDIT'], $roles);
    $role = $this->doctrine()->getRepository(Role::class)->findOneBy(['role' => 'ROLE_SECURITY_USERS_DELETE']);
    self::assertSame('Security / Users - delete', $role?->getName());
  }

  public function testARoleIsNotTurnedIntoAnotherOne(): void
  {
    $role = $this->doctrine()->getRepository(Role::class)->findOneBy(['role' => 'ROLE_SECURITY_ROLES']);
    self::assertInstanceOf(Role::class, $role);
    $this->login('editor');
    $crawler = $this->client->request('GET', "/austral-admin/security/roles/{$role->getId()}/edit");
    self::assertResponseIsSuccessful();

    $this->client->submit($crawler->filter('form[name="form"]')->form(['form[role]' => 'ROLE_SECURITY_USERS_DELETE']));
    self::assertResponseStatusCodeSame(403);
    $this->doctrine()->clear();
    self::assertNotNull($this->doctrine()->getRepository(Role::class)->findOneBy(['role' => 'ROLE_SECURITY_ROLES']));
  }

  private static function checkbox(Form $form, string $name): ChoiceFormField
  {
    $field = $form[$name];
    self::assertInstanceOf(ChoiceFormField::class, $field);

    return $field;
  }

  /**
   * newAccount
   *
   * @return array<string, string> Fields of the form of a new account, without its type
   */
  private function newAccount(): array
  {
    return [
      'form[username]' => 'created',
      'form[email]' => 'created@austral.dev',
      'form[plainPassword][first]' => 'Abcdefg1',
      'form[plainPassword][second]' => 'Abcdefg1',
    ];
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
