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

namespace Austral\SecurityBundle\Tests\Repository;

use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Note;
use Austral\SecurityBundle\Tests\Fixtures\Entity\ObjectRight;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Ticket;
use Austral\SecurityBundle\Tests\Fixtures\Identifier\BinaryNote;
use Austral\SecurityBundle\Tests\Fixtures\Identifier\CompositeNote;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The rights of the objects, by class and id of the object.
 */
final class ObjectRightRepositoryTest extends TestCase
{
  private SecurityKit $kit;
  private ObjectRightEntityManager $rights;

  /**
   * {@inheritDoc}
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->rights = new ObjectRightEntityManager($this->kit->doctrine, $this->kit->dispatcher, ObjectRight::class);
  }

  /**
   * testTheRightOfAnObject
   *
   * @return void
   */
  public function testTheRightOfAnObject(): void
  {
    $note = new Note();
    $ticket = new Ticket();
    self::assertSame($note->getId(), $this->rights->objectId($note));
    self::assertNull($this->rights->objectId($ticket), 'The id does not exist before the insertion.');
    self::assertNull($this->rights->retrieveByObject($ticket));
    $this->kit->doctrine->persist($note);
    $this->kit->doctrine->persist($ticket);
    $this->kit->doctrine->flush();
    self::assertSame($ticket->getId(), $this->rights->objectId($ticket));
    self::assertNotSame('', $ticket->getId());

    $right = $this->right(Note::class, $note->getId());
    self::assertSame($right, $this->rights->retrieveByObject($note));
    self::assertNull($this->rights->retrieveByObject($ticket));
    self::assertSame([$right], $this->rights->selectByObjects(Note::class, [$note->getId(), 'unknown']));
    self::assertSame([], $this->rights->selectByObjects(Ticket::class, [$note->getId()]));
    self::assertSame([], $this->rights->selectByObjects(Note::class, []));
  }

  /**
   * @return iterable<string, array{object, string}>
   */
  public static function refusedIdentifiers(): iterable
  {
    yield 'binary' => [new BinaryNote(), 'BinaryNote": they need one identifier, a string or an integer (type "binary" given)'];
    yield 'composite' => [new CompositeNote(), 'CompositeNote": they need one identifier, a string or an integer (composite'];
  }

  /**
   * testTheIdentifierIsAStringOrAnInteger
   *
   * @param object $object
   * @param string $message
   *
   * @return void
   */
  #[DataProvider('refusedIdentifiers')]
  public function testTheIdentifierIsAStringOrAnInteger(object $object, string $message): void
  {
    $this->expectException(\LogicException::class);
    $this->expectExceptionMessage($message);
    $this->rights->objectId($object);
  }

  /**
   * testTheObjectsGrantedToAUser
   *
   * @return void
   */
  public function testTheObjectsGrantedToAUser(): void
  {
    $jane = $this->kit->user();
    $john = $this->kit->user('john@austral.dev');
    $editors = $this->kit->group('editors');
    $authors = $this->kit->group('authors');
    $this->right(Note::class, 'owned')->setOwner($jane)->addGroup($editors)->addGroup($authors);
    $this->right(Note::class, 'shared')->setOwner($john)->addGroup($editors);
    $this->right(Note::class, 'foreign')->setOwner($john);
    $this->right(Note::class, 'nobody');
    $this->right(Ticket::class, 'owned')->setOwner($john);
    $this->kit->doctrine->flush();
    $ids = ['owned', 'shared', 'foreign', 'nobody', 'unknown'];

    self::assertSame(['owned'], $this->rights->selectGrantedIds(Note::class, $ids, $jane->getId(), []));
    self::assertEqualsCanonicalizing(['owned', 'shared'], $this->rights->selectGrantedIds(Note::class, $ids, $jane->getId(), [$editors->getId(), $authors->getId()]), 'Each id once.');
    self::assertSame([], $this->rights->selectGrantedIds(Ticket::class, $ids, $jane->getId(), [$editors->getId()]));
    self::assertSame([], $this->rights->selectGrantedIds(Note::class, [], $jane->getId(), [$editors->getId()]));
  }

  /**
   * testOneRightByObject
   *
   * @return void
   */
  public function testOneRightByObject(): void
  {
    $this->right(Note::class, 'note');
    $this->right(Ticket::class, 'note');

    $this->expectException(UniqueConstraintViolationException::class);
    $this->right(Note::class, 'note');
  }

  /**
   * testTheColumns
   *
   * @return void
   */
  public function testTheColumns(): void
  {
    $schema = $this->kit->doctrine->getConnection()->createSchemaManager();
    $columns = array_keys($schema->listTableColumns('austral_security_object_right'));
    sort($columns);
    self::assertSame(['id', 'module', 'object_class', 'object_id', 'owner_id'], $columns);
    $columns = array_keys($schema->listTableColumns('austral_security_object_right_group'));
    sort($columns);
    self::assertSame(['group_id', 'object_right_id'], $columns);

    $onDelete = [];
    foreach (['austral_security_object_right', 'austral_security_object_right_group'] as $table)
    {
      foreach ($schema->listTableForeignKeys($table) as $foreignKey)
      {
        $onDelete[$foreignKey->getLocalColumns()[0]] = $foreignKey->onDelete();
      }
    }
    ksort($onDelete);
    self::assertSame(['group_id' => 'CASCADE', 'object_right_id' => 'CASCADE', 'owner_id' => 'SET NULL'], $onDelete, 'A user deleted leaves the object without owner.');
  }

  /**
   * right
   *
   * @param class-string $class
   * @param string       $id
   *
   * @return ObjectRight
   */
  private function right(string $class, string $id): ObjectRight
  {
    $right = new ObjectRight()->setModule('test')->setObjectClass($class)->setObjectId($id);
    self::assertInstanceOf(ObjectRight::class, $right);
    $this->kit->doctrine->persist($right);
    $this->kit->doctrine->flush();

    return $right;
  }
}
