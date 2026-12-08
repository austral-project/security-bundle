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

use Austral\SecurityBundle\LoginLink\LoginLinkRequester;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\ServiceLocatorTagPass;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Austral Login Link Handler Pass.
 *
 * Gives the LoginLinkRequester the login link handler of each firewall with "login_link" in security.yaml
 * (tag "security.authenticator.login_linker" set by SecurityBundle, attribute "firewall"), by firewall name.
 * Nothing to configure: as for remember_me, the firewall decides.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class LoginLinkHandlerPass implements CompilerPassInterface
{
  public const string TAG = 'security.authenticator.login_linker';

  /**
   * @param ContainerBuilder $container
   *
   * @return void
   */
  public function process(ContainerBuilder $container): void
  {
    if (!$container->hasDefinition(LoginLinkRequester::class))
    {
      return;
    }
    $handlers = [];
    foreach ($container->findTaggedServiceIds(self::TAG) as $id => $tags)
    {
      foreach ($tags as $tag)
      {
        if (isset($tag['firewall']) && \is_string($tag['firewall']) && '' !== $tag['firewall'])
        {
          $handlers[$tag['firewall']] = new Reference($id);
        }
      }
    }
    ksort($handlers);
    $container->getDefinition(LoginLinkRequester::class)
      ->setArgument('$handlers', ServiceLocatorTagPass::register($container, $handlers));
  }
}
