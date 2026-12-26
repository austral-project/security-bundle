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

use Austral\SecurityBundle\Profiler\ProfilerTokenStorage;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Austral Profiler Token Storage Pass.
 *
 * Gives ProfilerTokenStorage to the collector of SecurityBundle, which only exists with the profiler: the web debug toolbar
 * shows the username of the user.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class ProfilerTokenStoragePass implements CompilerPassInterface
{
  public const string COLLECTOR = 'data_collector.security';

  /**
   * @param ContainerBuilder $container
   *
   * @return void
   */
  public function process(ContainerBuilder $container): void
  {
    if (!$container->hasDefinition(self::COLLECTOR))
    {
      return;
    }
    $collector = $container->getDefinition(self::COLLECTOR);
    $tokenStorage = $collector->getArguments()[0] ?? null;
    // Another collector, of the application: it is kept
    if ($tokenStorage instanceof Reference && 'security.untracked_token_storage' === (string) $tokenStorage)
    {
      $collector->replaceArgument(0, new Definition(ProfilerTokenStorage::class, [$tokenStorage]));
    }
  }
}
