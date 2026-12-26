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

namespace Austral\SecurityBundle\Tests\Bridge\Admin\ObjectRight;

use Austral\AdminBundle\Event\AdminEvents;
use Austral\AdminBundle\Event\DeleteAdminEvent;
use Austral\AdminBundle\Module\ModuleFactory;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\OwnerObjectRight;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Note;
use Austral\SecurityBundle\Tests\Fixtures\Entity\ObjectRight;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Ticket;
use Doctrine\ORM\Tools\Pagination\Paginator;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\DomCrawler\Field\ChoiceFormField;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;

/**
 * The object rights in the admin: a user sees his objects and those of his groups; the right of an object is created and
 * deleted with it, and changed in its form by a user who sees all the objects.
 */
final class ObjectRightTest extends ObjectRightWebTestCase
{
  /**
   * testAUserSeesHisObjectsAndThoseOfHisGroups
   *
   * @param class-string<Note|Ticket> $class
   * @param string                    $module
   *
   * @return void
   */
  #[DataProvider('kinds')]
  public function testAUserSeesHisObjectsAndThoseOfHisGroups(string $class, string $module): void
  {
    $ids = [
      'mine' => $this->object($class, 'mine', 'editor'),
      'shared' => $this->object($class, 'shared', 'root', 'editors'),
      'foreign' => $this->object($class, 'foreign', 'admin'),
      'orphan' => $this->object($class, 'orphan'),
    ];
    $visible = ['mine' => true, 'shared' => true, 'foreign' => false, 'orphan' => false];

    $this->login('editor');
    $list = $this->client->request('GET', "/austral-admin/{$module}")->filter('tbody')->text();
    $this->client->request('GET', "/austral-admin/{$module}/export.csv");
    self::assertResponseIsSuccessful();
    $csv = $this->client->getInternalResponse()->getContent();
    foreach ($visible as $name => $seen)
    {
      self::assertSame($seen, str_contains($list, $name), "{$name} in the list");
      self::assertSame($seen, str_contains($csv, $name), "{$name} in the export");
      $this->client->request('GET', "/austral-admin/{$module}/{$ids[$name]}/edit");
      self::assertResponseStatusCodeSame($seen ? 200 : 404, "Edition of {$name}");
    }
    foreach (['delete', 'duplicate'] as $action)
    {
      $this->send("/austral-admin/{$module}/{$ids['foreign']}/{$action}");
      self::assertResponseStatusCodeSame(404, $action);
    }

    $this->send("/austral-admin/{$module}/batch", ['action' => 'delete', 'ids' => array_values($ids)]);
    self::assertResponseRedirects();
    self::assertSame(['foreign', 'orphan'], $this->names($class));

    $this->login('root');
    $this->client->request('GET', "/austral-admin/{$module}/{$ids['foreign']}/edit");
    self::assertResponseIsSuccessful('Root sees everything.');
    $this->login('admin');
    $this->client->request('GET', "/austral-admin/{$module}/{$ids['foreign']}/edit");
    self::assertResponseStatusCodeSame(403, 'The owner needs the rights on the module.');
  }

  /**
   * testTheRightOfAnObjectDoesNotOpenAnotherClass
   * The same id in two modules.
   *
   * @return void
   */
  public function testTheRightOfAnObjectDoesNotOpenAnotherClass(): void
  {
    $id = $this->object(Ticket::class, 'foreign', 'admin');
    $this->doctrine()->persist(new ObjectRight()->setModule('note')->setObjectClass(Note::class)->setObjectId($id)->setOwner($this->findUser('editor')));
    $this->doctrine()->flush();
    $this->login('editor');

    $this->client->request('GET', "/austral-admin/ticket/{$id}/edit");
    self::assertResponseStatusCodeSame(404);
  }

  /**
   * testTheOwnerOfANewObject
   *
   * @param class-string<Note|Ticket> $class
   * @param string                    $module
   *
   * @return void
   */
  #[DataProvider('kinds')]
  public function testTheOwnerOfANewObject(string $class, string $module): void
  {
    $this->login('editor');
    $this->save("/austral-admin/{$module}/new", ['name' => 'created']);
    self::assertResponseRedirects();
    $this->client->followRedirect();
    self::assertResponseIsSuccessful('The user opens the object that he created.');

    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right($class, $this->findByName($class, 'created')->getId()));
    self::assertSame($module, $this->doctrine()->getRepository(ObjectRight::class)->findOneBy([])?->getModule());
  }

  /**
   * testAnInvalidCreationHasNoRight
   *
   * @return void
   */
  public function testAnInvalidCreationHasNoRight(): void
  {
    $this->login('editor');
    $this->save('/austral-admin/note/new', ['name' => '']);

    self::assertResponseStatusCodeSame(422);
    self::assertSame(0, $this->doctrine()->getRepository(ObjectRight::class)->count([]));
  }

  /**
   * testTheOwnerOfACopy
   *
   * @param class-string<Note|Ticket> $class
   * @param string                    $module
   *
   * @return void
   */
  #[DataProvider('kinds')]
  public function testTheOwnerOfACopy(string $class, string $module): void
  {
    $source = $this->object($class, 'shared', 'root', 'editors');
    $this->login('editor');
    $this->send("/austral-admin/{$module}/{$source}/duplicate");

    self::assertResponseRedirects();
    self::assertSame(1, preg_match('#/([^/]+)/edit$#', (string) $this->client->getResponse()->headers->get('Location'), $match));
    self::assertNotSame($source, $match[1]);
    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right($class, $match[1]), 'The copy is the object of the user, not of the groups of its source.');
    self::assertSame(['owner' => 'root', 'groups' => ['editors']], $this->right($class, $source));
  }

  /**
   * testTheRightIsNeitherShownNorChangedWithoutTheRole
   *
   * @return void
   */
  public function testTheRightIsNeitherShownNorChangedWithoutTheRole(): void
  {
    $mine = $this->object(Note::class, 'mine', 'editor');
    $this->login('editor');
    foreach (['new', "{$mine}/edit"] as $page)
    {
      $crawler = $this->client->request('GET', "/austral-admin/note/{$page}");
      self::assertResponseIsSuccessful();
      self::assertCount(0, $crawler->filter('[name^="form[objectRight"]'), $page);
    }

    $forged = ['objectRightOwner' => $this->findUser('admin')->getId(), 'objectRightGroups' => [$this->findGroup('editors')->getId()]];
    $this->save("/austral-admin/note/{$mine}/edit", $forged);
    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right(Note::class, $mine));

    $this->save('/austral-admin/note/new', $forged + ['name' => 'forged']);
    foreach ($this->doctrine()->getRepository(ObjectRight::class)->findAll() as $right)
    {
      self::assertSame('editor', $right->getOwner()?->getUsername());
      self::assertCount(0, $right->getGroups());
    }
  }

  /**
   * testTheRightInTheForm
   *
   * @param class-string<Note|Ticket> $class
   * @param string                    $module
   *
   * @return void
   */
  #[DataProvider('kinds')]
  public function testTheRightInTheForm(string $class, string $module): void
  {
    $orphan = $this->object($class, 'orphan');
    $url = "/austral-admin/{$module}/{$orphan}/edit";
    $this->seeAllTheObjects();
    $this->findGroup('editors')->setIsShareable(true);
    $this->doctrine()->flush();
    $admin = $this->findUser('admin')->getId();
    $group = $this->findGroup('editors')->getId();
    $this->login('editor');

    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    self::assertStringContainsString('Access to this object', $crawler->filter('main')->text());
    self::assertCount(1, $crawler->filter('select[name="form[objectRightOwner]"]'));
    self::assertCount(1, $crawler->filter('select[name="form[objectRightGroups][]"][multiple]'));

    $this->save($url, ['name' => 'orphan 2']);
    self::assertResponseRedirects();
    self::assertNull($this->right($class, $orphan), 'Nothing chosen: no right.');
    $this->save($url, ['objectRightOwner' => $admin, 'objectRightGroups' => [$group]]);
    self::assertResponseRedirects();
    self::assertSame(['owner' => 'admin', 'groups' => ['editors']], $this->right($class, $orphan));
    $this->save($url, ['name' => 'orphan 3']);
    self::assertSame(['owner' => 'admin', 'groups' => ['editors']], $this->right($class, $orphan), 'The form has the values of the right.');
    $this->save($url, ['objectRightOwner' => '', 'objectRightGroups' => null]);
    self::assertResponseRedirects();
    self::assertSame(['owner' => null, 'groups' => []], $this->right($class, $orphan));

    $crawler = $this->client->request('GET', "/austral-admin/{$module}/new");
    $owner = $crawler->filter('form[name="form"]')->form()['form[objectRightOwner]'];
    self::assertInstanceOf(ChoiceFormField::class, $owner);
    self::assertSame($this->findUser('editor')->getId(), $owner->getValue(), 'The user by default.');
    $this->save("/austral-admin/{$module}/new", ['name' => 'created', 'objectRightOwner' => $admin, 'objectRightGroups' => [$group]]);
    self::assertResponseRedirects();
    self::assertSame(['owner' => 'admin', 'groups' => ['editors']], $this->right($class, $this->findByName($class, 'created')->getId()));
  }

  /**
   * testTheOwnersOfTheForm
   * Root is only given by root, an existing owner stays.
   *
   * @return void
   */
  public function testTheOwnersOfTheForm(): void
  {
    $orphan = $this->object(Note::class, 'orphan');
    $rooted = $this->object(Note::class, 'rooted', 'root');
    $this->user('member', 'user');
    $this->user('disabled', 'admin')->setIsActive(false);
    $this->doctrine()->flush();
    $this->seeAllTheObjects();
    $root = $this->findUser('root')->getId();
    $values = fn (string $id): array => $this->client->request('GET', "/austral-admin/note/{$id}/edit")->filter('select[name="form[objectRightOwner]"] option')->each(static fn ($option): string => (string) $option->attr('value'));
    $admins = array_map(fn (string $username): string => $this->findUser($username)->getId(), ['admin', 'editor']);

    $this->login('editor');
    self::assertEqualsCanonicalizing($admins, array_values(array_filter($values($orphan))), 'The active administrators only.');
    $this->save("/austral-admin/note/{$orphan}/edit", ['objectRightOwner' => $root]);
    self::assertResponseStatusCodeSame(422);
    self::assertNull($this->right(Note::class, $orphan));
    self::assertContains($root, $values($rooted));
    $this->save("/austral-admin/note/{$rooted}/edit", ['name' => 'renamed']);
    self::assertSame(['owner' => 'root', 'groups' => []], $this->right(Note::class, $rooted));

    $this->login('root');
    self::assertEqualsCanonicalizing([...$admins, $root], array_values(array_filter($values($orphan))));
  }

  /**
   * testTheRightIsDeletedWithTheObject
   *
   * @param class-string<Note|Ticket> $class
   * @param string                    $module
   *
   * @return void
   */
  #[DataProvider('kinds')]
  public function testTheRightIsDeletedWithTheObject(string $class, string $module): void
  {
    $ids = array_map(fn (string $name): string => $this->object($class, $name, 'editor', 'editors'), ['one', 'two', 'three', 'four', 'five']);
    $kept = $this->object($class, 'foreign', 'root');
    $this->login('editor');

    $this->send("/austral-admin/{$module}/{$ids[0]}/delete");
    self::assertNull($this->right($class, $ids[0]));
    self::assertNotNull($this->right($class, $ids[1]));
    $this->send("/austral-admin/{$module}/batch", ['action' => 'delete', 'ids' => [$ids[1], $ids[2]]]);
    self::assertNull($this->right($class, $ids[1]));
    self::assertNull($this->right($class, $ids[2]));

    $object = $this->findByName($class, 'four');
    $this->doctrine()->remove($object);
    $this->doctrine()->flush();
    self::assertNull($this->right($class, $ids[3]), 'Deleted outside of the admin.');

    $this->send("/austral-admin/{$module}/delete-all");
    self::assertSame(['foreign'], $this->names($class));
    self::assertSame(1, $this->doctrine()->getRepository(ObjectRight::class)->count([]));
    self::assertSame(['owner' => 'root', 'groups' => []], $this->right($class, $kept));
    self::assertSame('editors', $this->findGroup('editors')->getKeyname(), 'The groups are not deleted with the right.');
  }

  /**
   * testAReplacedDeletionKeepsTheRight
   *
   * @return void
   */
  public function testAReplacedDeletionKeepsTheRight(): void
  {
    $dispatcher = static::getContainer()->get('event_dispatcher');
    self::assertInstanceOf(EventDispatcherInterface::class, $dispatcher);
    $dispatcher->addListener(AdminEvents::DELETE, static function (DeleteAdminEvent $event): void {
      $event->replace('trashed');
    });
    $mine = $this->object(Note::class, 'mine', 'editor');
    $this->login('editor');

    $this->send("/austral-admin/note/{$mine}/delete");
    self::assertResponseRedirects();
    self::assertSame(['mine'], $this->names(Note::class));
    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right(Note::class, $mine));
  }

  /**
   * testTheRestrictionCanBeAppliedTwice
   * The names of the subquery are used once in a query, that can be counted and paginated.
   *
   * @return void
   */
  public function testTheRestrictionCanBeAppliedTwice(): void
  {
    foreach (['mine 1', 'mine 2', 'mine 3'] as $name)
    {
      $this->object(Note::class, $name, 'editor', 'editors');
    }
    $this->object(Note::class, 'foreign', 'root');
    $user = $this->findUser('editor');
    $container = static::getContainer();
    $tokenStorage = $container->get('security.token_storage');
    $factory = $container->get(ModuleFactory::class);
    $rule = $container->get(OwnerObjectRight::class);
    self::assertInstanceOf(TokenStorageInterface::class, $tokenStorage);
    self::assertInstanceOf(ModuleFactory::class, $factory);
    self::assertInstanceOf(OwnerObjectRight::class, $rule);
    $module = $factory->create('note');
    $queryBuilder = fn () => $this->doctrine()->getRepository(Note::class)->createQueryBuilder('root');

    $query = $queryBuilder();
    $rule->restrict($module, $query, 'root', 'list');
    self::assertSame([], $query->getQuery()->getResult(), 'Nothing without a user.');

    $tokenStorage->setToken(new UsernamePasswordToken($user, 'austral_admin', $user->getRoles()));
    $query = $queryBuilder();
    $rule->restrict($module, $query, 'root', 'list');
    $rule->restrict($module, $query, 'root', 'list');
    $paginator = new Paginator($query->setMaxResults(2));
    self::assertCount(3, $paginator);
    self::assertCount(2, iterator_to_array($paginator));
  }

  /**
   * testTheRoleInTheFormOfTheGroups
   *
   * @return void
   */
  public function testTheRoleInTheFormOfTheGroups(): void
  {
    $this->login('root');
    $crawler = $this->client->request('GET', '/austral-admin/security/groups/new');

    self::assertResponseIsSuccessful();
    self::assertStringContainsString('See all the objects', $crawler->filter('main')->text());
  }

  /**
   * testMyAccount
   *
   * @return void
   */
  public function testMyAccount(): void
  {
    $this->login('editor');
    $crawler = $this->client->request('GET', '/austral-admin/me');

    self::assertResponseIsSuccessful('The account has no owner: it is not concerned by the default value of the option.');
    self::assertCount(0, $crawler->filter('[name^="form[objectRight"]'));
  }
}
