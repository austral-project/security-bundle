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

namespace Austral\SecurityBundle\Tests\Profiler;

use Austral\SecurityBundle\DependencyInjection\Compiler\ProfilerTokenStoragePass;
use Austral\SecurityBundle\Profiler\ProfilerTokenStorage;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\DataCollector\SecurityDataCollector;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\User\InMemoryUser;

final class ProfilerTokenStorageTest extends TestCase
{
  public function testTheToolbarShowsTheUsername(): void
  {
    $user = new User();
    $user->setUsername('jane')->setEmail('jane@austral.dev');
    $token = new UsernamePasswordToken($user, 'main', ['ROLE_USER']);
    $storage = new TokenStorage();
    $storage->setToken($token);

    $collector = new SecurityDataCollector(new ProfilerTokenStorage($storage));
    $collector->collect(new Request(), new Response());
    $collector->lateCollect();

    self::assertSame('jane', $collector->getUser());
    self::assertTrue($collector->isAuthenticated());
    self::assertSame($token, $storage->getToken(), 'The token of the request does not change.');
    self::assertSame($user, $token->getUser());
    self::assertSame($user->getId(), $token->getUserIdentifier());
  }

  public function testTheOtherTokensAreKept(): void
  {
    $storage = new TokenStorage();
    $profiler = new ProfilerTokenStorage($storage);
    self::assertNull($profiler->getToken());

    $token = new UsernamePasswordToken(new InMemoryUser('memory', null), 'main');
    $profiler->setToken($token);
    self::assertSame($token, $storage->getToken());
    self::assertSame($token, $profiler->getToken());
  }

  /**
   * With the definition of SecurityBundle: another argument would leave the id in the toolbar without a word.
   */
  public function testTheCollectorOfSymfony(): void
  {
    $container = new ContainerBuilder();
    new ProfilerTokenStoragePass()->process($container);
    self::assertFalse($container->hasDefinition(ProfilerTokenStoragePass::COLLECTOR), 'Without the profiler.');

    $directory = \dirname((string) new \ReflectionClass(SecurityDataCollector::class)->getFileName(), 2).'/Resources/config';
    new PhpFileLoader($container, new FileLocator($directory))->load('collectors.php');
    new ProfilerTokenStoragePass()->process($container);
    $argument = $container->getDefinition(ProfilerTokenStoragePass::COLLECTOR)->getArgument(0);
    self::assertInstanceOf(Definition::class, $argument);
    self::assertSame(ProfilerTokenStorage::class, $argument->getClass());

    $other = new Reference('app.token_storage');
    $container->getDefinition(ProfilerTokenStoragePass::COLLECTOR)->replaceArgument(0, $other);
    new ProfilerTokenStoragePass()->process($container);
    self::assertSame($other, $container->getDefinition(ProfilerTokenStoragePass::COLLECTOR)->getArgument(0), 'The one of the application is kept.');
  }
}
