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

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;

/**
 * Before the optimization of the container: keeps the definitions of the services of a namespace (as the extensions
 * declared them) and the public aliases of these services, then makes these services public, so that the test can create
 * each one (a private service is inlined or removed by the compilation).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class BundleServicesPass implements CompilerPassInterface
{
  /**
   * @var array<string, array{autowired: bool, autoconfigured: bool, public: bool, controller: bool}> Service id => flags
   */
  public private(set) array $services = [];

  /**
   * @var list<string> The public aliases of the services of the namespace, sorted
   */
  public private(set) array $publicAliases = [];

  /**
   * BundleServicesPass constructor
   *
   * @param string $namespace Namespace of the services of the bundle
   */
  public function __construct(private readonly string $namespace)
  {
  }

  /**
   * {@inheritDoc}
   */
  public function process(ContainerBuilder $container): void
  {
    foreach ($container->getDefinitions() as $id => $definition)
    {
      if (!str_starts_with($id, $this->namespace) || str_starts_with($id, $this->namespace.'Tests\\') || $definition->isAbstract())
      {
        continue;
      }
      $this->services[$id] = [
        'autowired' => $definition->isAutowired(),
        'autoconfigured' => $definition->isAutoconfigured(),
        'public' => $definition->isPublic(),
        'controller' => $definition->hasTag('controller.service_arguments'),
      ];
      $definition->setPublic(true);
    }
    foreach ($container->getAliases() as $id => $alias)
    {
      if ($alias->isPublic() && str_starts_with((string) $alias, $this->namespace))
      {
        $this->publicAliases[] = $id;
      }
    }
    sort($this->publicAliases);
  }
}
