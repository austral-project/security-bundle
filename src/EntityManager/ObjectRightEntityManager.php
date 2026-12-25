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

namespace Austral\SecurityBundle\EntityManager;

use Austral\EntityBundle\EntityManager\EntityManager;
use Austral\SecurityBundle\Entity\Interfaces\ObjectRightInterface;
use Austral\SecurityBundle\Repository\ObjectRightRepository;
use Doctrine\DBAL\Types\AsciiStringType;
use Doctrine\DBAL\Types\BigIntType;
use Doctrine\DBAL\Types\GuidType;
use Doctrine\DBAL\Types\IntegerType;
use Doctrine\DBAL\Types\SmallIntType;
use Doctrine\DBAL\Types\StringType;
use Doctrine\DBAL\Types\Type;
use Doctrine\ORM\Mapping\ClassMetadata;

/**
 * Austral Object Right Entity Manager.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends EntityManager<object>
 */
class ObjectRightEntityManager extends EntityManager
{
  /**
   * Types of the ids that a right can hold: the same text in PHP and in the database. A binary id (types uuid and ulid
   * of symfony/doctrine-bridge) has not.
   *
   * @var list<class-string<Type>>
   */
  private const array IDENTIFIER_TYPES = [
    StringType::class,
    AsciiStringType::class,
    GuidType::class,
    IntegerType::class,
    SmallIntType::class,
    BigIntType::class,
  ];

  /**
   * {@inheritDoc}
   */
  public function getRepository(?string $entity = null): ?ObjectRightRepository
  {
    return $this->repository instanceof ObjectRightRepository ? $this->repository : null;
  }

  /**
   * create
   *
   * @param array<string, mixed> $values
   *
   * @return ObjectRightInterface
   *
   * @throws \LogicException when the class of the application does not implement ObjectRightInterface
   */
  public function create(array $values = []): ObjectRightInterface
  {
    $right = parent::create($values);
    if (!$right instanceof ObjectRightInterface)
    {
      throw new \LogicException(\sprintf('The object right class must implement "%s".', ObjectRightInterface::class));
    }

    return $right;
  }

  /**
   * retrieveByObject
   *
   * @param object $object Entity of the application
   *
   * @return ObjectRightInterface|null Null too when the object has no id yet
   */
  public function retrieveByObject(object $object): ?ObjectRightInterface
  {
    $objectId = $this->objectId($object);

    return null !== $objectId ? $this->rightRepository()->retrieveByObject($this->objectClass($object), $objectId) : null;
  }

  /**
   * selectByObjects
   *
   * @param string       $objectClass Class given by objectClass()
   * @param list<string> $objectIds
   *
   * @return list<ObjectRightInterface>
   */
  public function selectByObjects(string $objectClass, array $objectIds): array
  {
    return $this->rightRepository()->selectByObjects($objectClass, $objectIds);
  }

  /**
   * selectGrantedIds
   * The objects, among the ids given, whose owner is the user or that list one of the groups.
   *
   * @param string       $objectClass Class given by objectClass()
   * @param list<string> $objectIds
   * @param string       $userId
   * @param list<string> $groupIds
   *
   * @return list<string>
   */
  public function selectGrantedIds(string $objectClass, array $objectIds, string $userId, array $groupIds): array
  {
    return $this->rightRepository()->selectGrantedIds($objectClass, $objectIds, $userId, $groupIds);
  }

  /**
   * objectClass
   * The class of an object in the rights: the mapped one (never a proxy), the root one of an inheritance, so that an
   * object has the same right in the module of its class and in the module of a parent class.
   *
   * @param object|string $object Entity or its class
   *
   * @return string
   */
  public function objectClass(object|string $object): string
  {
    /** @var class-string $class */
    $class = \is_object($object) ? $object::class : $object;

    return $this->objectMetadata($class)->rootEntityName;
  }

  /**
   * objectId
   * The id of an object in the rights. An id made by Doctrine or the database (GeneratedValue) exists once the object
   * is managed: before, a new object has none, and a copy still has the one of its source.
   *
   * @param object $object
   *
   * @return string|null
   */
  public function objectId(object $object): ?string
  {
    $doctrine = $this->getDoctrineEntityManager();
    $metadata = $this->objectMetadata($object::class);
    if (!$metadata->isIdentifierNatural() && !$doctrine->getUnitOfWork()->isInIdentityMap($object))
    {
      return null;
    }
    $values = $metadata->getIdentifierValues($object);
    $value = 1 === \count($values) ? reset($values) : null;

    return \is_scalar($value) || $value instanceof \Stringable ? (string) $value : null;
  }

  /**
   * objectMetadata
   * Metadata of the class of an object with a right, checked: with an id that a right cannot hold, no right would ever be
   * found, and the users would lose their objects without any message.
   *
   * @param class-string $class
   *
   * @return ClassMetadata<object>
   *
   * @throws \LogicException when the entity has not one id, a string or an integer
   */
  private function objectMetadata(string $class): ClassMetadata
  {
    $metadata = $this->getDoctrineEntityManager()->getClassMetadata($class);
    $fields = $metadata->getIdentifierFieldNames();
    $name = 1 === \count($fields) ? $metadata->getTypeOfField($fields[0]) : null;
    $type = null !== $name ? Type::getType($name) : null;
    foreach (self::IDENTIFIER_TYPES as $supported)
    {
      if ($type instanceof $supported)
      {
        return $metadata;
      }
    }

    throw new \LogicException(\sprintf('The object rights cannot be used with the entity "%s": they need one identifier, a string or an integer (%s given). Disable them on its admin modules ("objectRights: false").', $metadata->getName(), null !== $name ? "type \"{$name}\"" : 'composite or association'));
  }

  /**
   * rightRepository
   *
   * @return ObjectRightRepository
   *
   * @throws \LogicException when the entity of the application has another repository: the rights cannot be read
   */
  private function rightRepository(): ObjectRightRepository
  {
    return $this->getRepository() ?? throw new \LogicException(\sprintf('The repository of the entity "%s" must be "%s" or a class that extends it.', $this->getClass(), ObjectRightRepository::class));
  }
}
