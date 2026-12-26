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

use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Note;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Ticket;
use Symfony\Component\DomCrawler\Crawler;

/**
 * An object shared by its owner (option "objectRightsSharing", on the module of the notes only) and the groups that
 * inherit from the group chosen.
 */
final class ObjectSharingTest extends ObjectRightWebTestCase
{
  protected static function adminConfig(): array
  {
    $config = parent::adminConfig();
    $config['modules']['note']['objectRightsSharing'] = true;

    return $config;
  }

  public function testTheOwnerSharesWithHisGroups(): void
  {
    $this->shareable('editors');
    $this->shareable('others');
    $mine = $this->object(Note::class, 'mine', 'editor');
    $url = "/austral-admin/note/{$mine}/edit";
    $this->login('editor');

    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter('[name^="form[objectRightOwner]"]'), 'The owner is not changed here.');
    self::assertSame(['Editors'], $this->offered($crawler));

    $groups = ['objectRightGroups' => [$this->findGroup('editors')->getId()]];
    $this->save($url, $groups + ['objectRightOwner' => $this->findUser('admin')->getId()]);
    self::assertResponseStatusCodeSame(422, 'The owner sent by hand is refused.');
    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right(Note::class, $mine));
    $this->save($url, $groups);
    self::assertResponseRedirects();
    self::assertSame(['owner' => 'editor', 'groups' => ['editors']], $this->right(Note::class, $mine));

    $this->save($url, ['objectRightGroups' => [$this->findGroup('others')->getId()]]);
    self::assertResponseStatusCodeSame(422, 'Not one of his groups.');
    self::assertSame(['owner' => 'editor', 'groups' => ['editors']], $this->right(Note::class, $mine));

    $this->save($url, ['objectRightGroups' => null]);
    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right(Note::class, $mine));
  }

  /**
   * A form refused changes nothing, even when something else is saved later in the request.
   */
  public function testAFormRefusedSharesNothing(): void
  {
    $this->shareable('editors');
    $mine = $this->object(Note::class, 'mine', 'editor');
    $this->login('editor');

    $this->save("/austral-admin/note/{$mine}/edit", ['name' => '', 'objectRightGroups' => [$this->findGroup('editors')->getId()]]);
    self::assertResponseStatusCodeSame(422);
    $this->doctrine()->flush();

    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right(Note::class, $mine));
  }

  public function testANewObjectIsShared(): void
  {
    $this->shareable('editors');
    $this->login('editor');

    $this->save('/austral-admin/note/new', ['name' => 'created', 'objectRightGroups' => [$this->findGroup('editors')->getId()]]);

    self::assertResponseRedirects();
    self::assertSame(['owner' => 'editor', 'groups' => ['editors']], $this->right(Note::class, $this->findByName(Note::class, 'created')->getId()));
  }

  /**
   * The groups chosen by an administrator are neither shown nor lost.
   */
  public function testTheOtherGroupsAreKept(): void
  {
    $this->shareable('editors');
    $this->shareable('others');
    $mine = $this->object(Note::class, 'mine', 'editor', 'others');
    $url = "/austral-admin/note/{$mine}/edit";
    $this->login('editor');

    $crawler = $this->client->request('GET', $url);
    self::assertSame(['Editors'], $this->offered($crawler));
    self::assertStringContainsString('Other groups, chosen by an administrator', $crawler->filter('main')->text());
    $this->save($url, ['objectRightGroups' => [$this->findGroup('editors')->getId()]]);
    self::assertEqualsCanonicalizing(['others', 'editors'], $this->right(Note::class, $mine)['groups'] ?? []);
    $this->save($url, ['objectRightGroups' => null]);
    self::assertSame(['others'], $this->right(Note::class, $mine)['groups'] ?? null);
  }

  /**
   * Not for a user who has access by a group, not without a group to share with, not without the option.
   */
  public function testWhoDoesNotShare(): void
  {
    $mine = $this->object(Note::class, 'mine', 'editor');
    $ticket = $this->object(Ticket::class, 'ticket', 'editor');
    $received = $this->object(Note::class, 'received', 'admin', 'editors');
    $forged = ['objectRightGroups' => [$this->findGroup('editors')->getId()]];
    $this->login('editor');
    self::assertNull($this->fieldset("/austral-admin/note/{$mine}/edit"), 'No group can be used to share.');

    $this->shareable('editors');
    $this->login('editor');
    self::assertNotNull($this->fieldset("/austral-admin/note/{$mine}/edit"));
    self::assertNull($this->fieldset("/austral-admin/note/{$received}/edit"), 'Not the owner.');
    self::assertNull($this->fieldset("/austral-admin/ticket/{$ticket}/edit"), 'Module without the option.');

    $this->save("/austral-admin/note/{$received}/edit", ['objectRightGroups' => null, 'name' => 'renamed']);
    self::assertSame(['owner' => 'admin', 'groups' => ['editors']], $this->right(Note::class, $received));
    $this->save("/austral-admin/ticket/{$ticket}/edit", $forged);
    self::assertSame(['owner' => 'editor', 'groups' => []], $this->right(Ticket::class, $ticket));
  }

  /**
   * The groups offered to a user who sees every object: those that can be used to share, and those the object has.
   */
  public function testTheGroupsOfAnAdministrator(): void
  {
    $this->shareable('others');
    $note = $this->object(Note::class, 'note', 'admin', 'editors');
    $other = $this->object(Note::class, 'other', 'admin');
    $this->login('root');

    self::assertEqualsCanonicalizing(['Editors', 'others'], $this->offered($this->client->request('GET', "/austral-admin/note/{$note}/edit")));
    self::assertSame(['others'], $this->offered($this->client->request('GET', "/austral-admin/note/{$other}/edit")));
    $this->save("/austral-admin/note/{$note}/edit", ['name' => 'renamed']);
    self::assertSame(['editors'], $this->right(Note::class, $note)['groups'] ?? null);
  }

  /**
   * An object shared with a group is open to the users of the groups that inherit from it, not the other way round.
   */
  public function testTheAccessByAParent(): void
  {
    $base = $this->group('base', []);
    $child = $this->group('child', []);
    $this->findGroup('editors')->addParent($base);
    $child->addParent($this->findGroup('editors'));
    $this->doctrine()->flush();
    $shared = $this->object(Note::class, 'with the parent', 'admin', 'base');
    $closed = $this->object(Note::class, 'with the child', 'admin', 'child');
    $this->login('editor');

    $list = $this->client->request('GET', '/austral-admin/note')->filter('main')->text();
    self::assertStringContainsString('with the parent', $list);
    self::assertStringNotContainsString('with the child', $list);
    $this->client->request('GET', "/austral-admin/note/{$shared}/edit");
    self::assertResponseIsSuccessful();
    $this->client->request('GET', "/austral-admin/note/{$closed}/edit");
    self::assertResponseStatusCodeSame(404);
  }

  private function shareable(string $keyname): void
  {
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['keyname' => $keyname]) ?? $this->group($keyname, []);
    $group->setIsShareable(true);
    $this->doctrine()->flush();
  }

  /**
   * @return list<string>
   */
  private function offered(Crawler $crawler): array
  {
    return array_values(array_filter($crawler->filter('select[name="form[objectRightGroups][]"] option')->each(static fn (Crawler $option): string => trim($option->text()))));
  }

  private function fieldset(string $url): ?string
  {
    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    $fields = $crawler->filter('select[name^="form[objectRight"]');

    return $fields->count() ? $fields->attr('name') : null;
  }
}
