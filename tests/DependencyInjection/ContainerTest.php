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

namespace Austral\SecurityBundle\Tests\DependencyInjection;

use Austral\SecurityBundle\Tests\Fixtures\AdminKernel;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\Compiler\PassConfig;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * The container of the test application (AdminKernel with the admin, the rights by object, the two-factor
 * authentication and the passkeys): each service of the bundle is explicit and private, can be created, and only the
 * austral.security.* and austral.entity_manager.* aliases of the bundle are public. No module of this application has
 * the rights by object: ObjectRightPass removes OwnerObjectRight and ObjectRightListener.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class ContainerTest extends TestCase
{
  /**
   * Namespace of the services of the bundle.
   */
  private const string NAMESPACE = 'Austral\\SecurityBundle\\';

  /**
   * Public aliases of the bundle.
   *
   * @var list<string>
   */
  private const array PUBLIC_ALIASES = [
    'austral.entity_manager.group',
    'austral.entity_manager.object_right',
    'austral.entity_manager.passkey',
    'austral.entity_manager.role',
    'austral.entity_manager.user',
    'austral.security.login_link',
    'austral.security.passkey',
    'austral.security.password_reset',
    'austral.security.password_updater',
    'austral.security.phone_login',
    'austral.security.phone_registration',
    'austral.security.two_factor',
    'austral.security.user_checker',
    'austral.security.user_provider',
  ];

  /**
   * @var array{ContainerBuilder, BundleServicesPass}|null The compiled container and the services of the bundle
   */
  private static ?array $compiled = null;

  /**
   * serviceIds
   *
   * @return iterable<string, array{string}>
   */
  public static function serviceIds(): iterable
  {
    foreach (array_keys(self::compiled()[1]->services) as $id)
    {
      yield $id => [$id];
    }
  }

  /**
   * testEveryServiceCanBeCreated
   *
   * @param string $id
   *
   * @return void
   */
  #[DataProvider('serviceIds')]
  public function testEveryServiceCanBeCreated(string $id): void
  {
    // An exception when a service cannot be created
    self::compiled()[0]->get($id);

    $this->addToAssertionCount(1);
  }

  /**
   * testTheServicesAreExplicitAndPrivate
   * The controllers are public: the controller resolver reads them from the container.
   *
   * @return void
   */
  public function testTheServicesAreExplicitAndPrivate(): void
  {
    $services = self::compiled()[1]->services;

    self::assertNotEmpty($services);
    foreach ($services as $id => $service)
    {
      self::assertFalse($service['autowired'], "The service \"{$id}\" is autowired.");
      self::assertFalse($service['autoconfigured'], "The service \"{$id}\" is autoconfigured.");
      self::assertSame($service['controller'], $service['public'], "The service \"{$id}\" is public: only the controllers and the austral.* aliases are.");
    }
  }

  /**
   * testOnlyTheAustralAliasesArePublic
   *
   * @return void
   */
  public function testOnlyTheAustralAliasesArePublic(): void
  {
    [$container, $pass] = self::compiled();

    self::assertSame(self::PUBLIC_ALIASES, $pass->publicAliases);
    foreach (self::PUBLIC_ALIASES as $alias)
    {
      self::assertTrue($container->has($alias), $alias);
      $container->get($alias);
    }
  }

  /**
   * compiled
   * The container of the test application, compiled with BundleServicesPass.
   *
   * @return array{ContainerBuilder, BundleServicesPass}
   */
  private static function compiled(): array
  {
    if (null === self::$compiled)
    {
      $kernel = new AdminKernel('test', false, ['security' => ['two_factor' => true, 'passkey' => true]], true, true);
      new \ReflectionMethod($kernel, 'initializeBundles')->invoke($kernel);
      $container = new \ReflectionMethod($kernel, 'buildContainer')->invoke($kernel);
      \assert($container instanceof ContainerBuilder);
      $pass = new BundleServicesPass(self::NAMESPACE);
      // After the passes of the bundles, which remove the services not used by the configuration
      $container->addCompilerPass($pass, PassConfig::TYPE_BEFORE_OPTIMIZATION, -1000);
      // Set by the kernel when it dumps the container (cache of the files)
      $container->setParameter('container.build_id', 'test');
      $container->compile();
      self::$compiled = [$container, $pass];
    }

    return self::$compiled;
  }
}
