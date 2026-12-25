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

namespace Austral\SecurityBundle\DependencyInjection\Compiler;

use Austral\AdminBundle\Module\ModuleRegistry;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\ObjectRightListener;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\OwnerObjectRight;
use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;

/**
 * Austral Object Right Pass.
 *
 * The object rights are optional: without an admin module that enables them, their services are removed. With one, the
 * entity ObjectRight of the application is needed, unless the application has its own rule and not this entity: its
 * rule is then the only one.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class ObjectRightPass implements CompilerPassInterface
{
  /**
   * After ModuleRegistryPass of admin-bundle (0), before the services with the tag kernel.reset are read (-32).
   */
  public const int PRIORITY = -16;

  /**
   * Tag of the rules of admin-bundle (AustralAdminExtension::TAG_OBJECT_RIGHT).
   */
  private const string TAG = 'austral.admin.object_right';

  /**
   * process
   *
   * @param ContainerBuilder $container
   *
   * @return void
   *
   * @throws InvalidArgumentException when a module has the object rights and the application has not the entity
   */
  public function process(ContainerBuilder $container): void
  {
    if (!$container->hasDefinition(OwnerObjectRight::class))
    {
      return;
    }
    $paths = $this->modulePaths($container);
    $hasEntity = $container->hasDefinition(ObjectRightEntityManager::class);
    if ([] !== $paths && $hasEntity)
    {
      return;
    }
    $class = $container->getParameter('austral.entity.object_right.class');
    if ([] !== $paths && [OwnerObjectRight::class] === array_keys($container->findTaggedServiceIds(self::TAG)))
    {
      throw new InvalidArgumentException(\sprintf('The object rights are enabled on the admin modules "%s" and the class "%s" does not exist: create this entity (copy src/Skeleton/Entity/ObjectRight.php of austral/security-bundle) and its table, give its class in "austral_security.entities.object_right", or disable the object rights.', implode('", "', $paths), \is_string($class) ? $class : ''));
    }
    $container->removeDefinition(OwnerObjectRight::class);
    $container->removeDefinition(ObjectRightListener::class);
  }

  /**
   * modulePaths
   *
   * @param ContainerBuilder $container
   *
   * @return list<string> Paths of the admin modules with the object rights enabled
   */
  private function modulePaths(ContainerBuilder $container): array
  {
    if (!$container->hasDefinition(ModuleRegistry::class))
    {
      return [];
    }
    $definitions = $container->getDefinition(ModuleRegistry::class)->getArguments()['$rawDefinitions'] ?? [];

    return array_map('strval', array_keys(array_filter(\is_array($definitions) ? $definitions : [], static fn (mixed $definition): bool => \is_array($definition) && true === ($definition['object_rights'] ?? false))));
  }
}
