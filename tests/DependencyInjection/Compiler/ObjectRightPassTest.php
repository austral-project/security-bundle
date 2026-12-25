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

namespace Austral\SecurityBundle\Tests\DependencyInjection\Compiler;

use Austral\AdminBundle\AustralAdminBundle;
use Austral\AdminBundle\DependencyInjection\AustralAdminExtension;
use Austral\AdminBundle\DependencyInjection\Compiler\ModuleRegistryPass;
use Austral\AdminBundle\Module\ModuleRegistry;
use Austral\SecurityBundle\AustralSecurityBundle;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\ObjectRightListener;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\OwnerObjectRight;
use Austral\SecurityBundle\DependencyInjection\Compiler\ObjectRightPass;
use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;

/**
 * The rule and the listener of the object rights stay only when a module uses them and the entity exists.
 */
final class ObjectRightPassTest extends TestCase
{
  /**
   * @return iterable<string, array{bool, bool, bool, bool}>
   */
  public static function cases(): iterable
  {
    yield 'used' => [true, true, false, true];
    yield 'not used' => [false, true, false, false];
    yield 'neither used nor created' => [false, false, false, false];
    yield 'another rule, without the entity' => [true, false, true, false];
    yield 'another rule, with the entity' => [true, true, true, true];
  }

  /**
   * testTheServices
   *
   * @param bool $enabled   A module has the object rights
   * @param bool $entity    The entity exists
   * @param bool $otherRule The application has its own rule
   * @param bool $expected  The services stay
   *
   * @return void
   */
  #[DataProvider('cases')]
  public function testTheServices(bool $enabled, bool $entity, bool $otherRule, bool $expected): void
  {
    $container = $this->container($enabled, $entity, $otherRule);
    new ObjectRightPass()->process($container);

    self::assertSame($expected, $container->hasDefinition(OwnerObjectRight::class));
    self::assertSame($expected, $container->hasDefinition(ObjectRightListener::class));
  }

  /**
   * testTheEntityIsMissing
   *
   * @return void
   */
  public function testTheEntityIsMissing(): void
  {
    $this->expectException(InvalidArgumentException::class);
    $this->expectExceptionMessage('The object rights are enabled on the admin modules "pages" and the class "App\ObjectRight" does not exist');
    new ObjectRightPass()->process($this->container(true, false, false));
  }

  /**
   * testNothingWithoutAdminBundle
   *
   * @return void
   */
  public function testNothingWithoutAdminBundle(): void
  {
    $container = new ContainerBuilder();
    $before = array_keys($container->getDefinitions());
    new ObjectRightPass()->process($container);

    self::assertSame($before, array_keys($container->getDefinitions()));
  }

  /**
   * testThePassReadsTheModulesOfTheAdmin
   * After ModuleRegistryPass, that writes the definitions of the modules, whatever the order of the bundles.
   *
   * @return void
   */
  public function testThePassReadsTheModulesOfTheAdmin(): void
  {
    $container = new ContainerBuilder();
    new AustralSecurityBundle()->build($container);
    new AustralAdminBundle()->build($container);
    $classes = array_map(static fn (object $pass): string => $pass::class, $container->getCompilerPassConfig()->getBeforeOptimizationPasses());

    self::assertContains(ModuleRegistryPass::class, $classes);
    self::assertGreaterThan(array_search(ModuleRegistryPass::class, $classes, true), array_search(ObjectRightPass::class, $classes, true));
  }

  /**
   * container
   *
   * @param bool $enabled
   * @param bool $entity
   * @param bool $otherRule
   *
   * @return ContainerBuilder
   */
  private function container(bool $enabled, bool $entity, bool $otherRule): ContainerBuilder
  {
    $container = new ContainerBuilder();
    $container->setParameter('austral.entity.object_right.class', 'App\ObjectRight');
    $container->register(ModuleRegistry::class)->setArgument('$rawDefinitions', ['pages' => ['object_rights' => $enabled], 'news' => ['object_rights' => false]]);
    $container->register(OwnerObjectRight::class)->addTag(AustralAdminExtension::TAG_OBJECT_RIGHT);
    $container->register(ObjectRightListener::class);
    if ($entity)
    {
      $container->register(ObjectRightEntityManager::class);
    }
    if ($otherRule)
    {
      $container->register('app.rule')->addTag(AustralAdminExtension::TAG_OBJECT_RIGHT);
    }

    return $container;
  }
}
