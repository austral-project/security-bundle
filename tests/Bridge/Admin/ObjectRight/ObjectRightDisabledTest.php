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

use Austral\SecurityBundle\Bridge\Admin\ObjectRight\ObjectRightListener;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\OwnerObjectRight;
use Austral\SecurityBundle\Tests\Fixtures\AdminKernel;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Note;
use Austral\SecurityBundle\Tests\Fixtures\Entity\ObjectRight;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;

/**
 * The entity of the object rights exists and no module uses them; an application without the entity.
 */
final class ObjectRightDisabledTest extends ObjectRightWebTestCase
{
  /**
   * {@inheritDoc}
   */
  protected static function adminConfig(): array
  {
    return self::modules();
  }

  /**
   * testNothingWithoutTheOption
   *
   * @return void
   */
  public function testNothingWithoutTheOption(): void
  {
    self::assertFalse(static::getContainer()->has(OwnerObjectRight::class));
    self::assertFalse(static::getContainer()->has(ObjectRightListener::class));
    $orphan = $this->object(Note::class, 'orphan');

    $this->login('editor');
    $this->client->request('GET', "/austral-admin/note/{$orphan}/edit");
    self::assertResponseIsSuccessful();
    $this->save('/austral-admin/note/new', ['name' => 'created']);
    self::assertResponseRedirects();
    self::assertSame(['created', 'orphan'], $this->names(Note::class));
    self::assertSame(0, $this->doctrine()->getRepository(ObjectRight::class)->count([]));

    $this->login('root');
    $crawler = $this->client->request('GET', "/austral-admin/note/{$orphan}/edit");
    self::assertCount(0, $crawler->filter('[name^="form[objectRight"]'));
    $crawler = $this->client->request('GET', '/austral-admin/security/groups/new');
    self::assertStringNotContainsString('See all the objects', $crawler->filter('main')->text());
  }

  /**
   * testAnApplicationWithoutTheEntity
   *
   * @return void
   */
  public function testAnApplicationWithoutTheEntity(): void
  {
    $kernel = new AdminKernel('test', false, self::modules(), false);
    $kernel->boot();
    self::assertFalse($kernel->getContainer()->has('austral.entity_manager.object_right'));
    $kernel->shutdown();

    $kernel = new AdminKernel('test', false, ['object_rights' => true] + self::modules(), false);
    $this->expectException(InvalidArgumentException::class);
    $this->expectExceptionMessage('the class "App\Entity\Austral\SecurityBundle\ObjectRight" does not exist: create this entity');
    $kernel->boot();
  }
}
