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

use Austral\SecurityBundle\DependencyInjection\Compiler\PasskeyPass;
use Austral\SecurityBundle\DependencyInjection\Security\PasskeyFactory;
use Austral\SecurityBundle\Security\PasskeyAuthenticator;
use Austral\SecurityBundle\Security\UserChecker;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyKernel;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Filesystem\Filesystem;

/**
 * An application with "passkey" in a firewall and without what it needs does not start: the applications are real
 * (PasskeyKernel), the pass reads the services made by SecurityBundle.
 */
final class PasskeyPassTest extends TestCase
{
  private const array VERSION = ['signature_properties' => ['password', 'trustedTokenVersion']];

  /**
   * Another firewall, with its own session.
   */
  private const array OTHER = [
    'pattern' => '^/other',
    'provider' => 'austral_security_user',
    'form_login' => ['login_path' => 'app_other_login', 'check_path' => 'app_other_login'],
    'remember_me' => ['signature_properties' => ['password']],
  ];

  /**
   * wrongApplications
   *
   * @return iterable<string, array{PasskeyKernel, string}>
   */
  public static function wrongApplications(): iterable
  {
    $main = static fn (mixed $rememberMe): PasskeyKernel => new PasskeyKernel(firewalls: ['main' => ['remember_me' => $rememberMe]]);
    $shared = static fn (array $options): PasskeyKernel => new PasskeyKernel(firewalls: ['other' => ['context' => 'main'] + $options + self::OTHER]);
    $phone = static fn (array $options, array $firewalls = []): PasskeyKernel => new PasskeyKernel(firewalls: ['main' => ['passkey' => false] + $options] + $firewalls);

    yield 'without the entity' => [new PasskeyKernel(entity: false), 'The firewall "main" has "passkey" and the class "App\Entity\Austral\SecurityBundle\Passkey" does not exist'];
    yield 'the phone without the entity' => [new PasskeyKernel(entity: false, firewalls: ['main' => ['passkey' => false]]), 'The firewall "main" has "passkey_phone" and the class "App\Entity\Austral\SecurityBundle\Passkey" does not exist'];
    yield 'the phone without the user checker' => [$phone(['user_checker' => 'security.user_checker']), 'The firewall "main" has "passkey_phone": add "user_checker: austral.security.user_checker"'];
    yield 'the phone and cookies without the version' => [$phone(['remember_me' => ['signature_properties' => ['password', 'isActive']]]), 'The firewall "main" has "passkey_phone": add "trustedTokenVersion" to its "remember_me.signature_properties"'];
    yield 'the same session as the phone, without the user checker' => [$phone([], ['other' => ['context' => 'main', 'remember_me' => self::VERSION] + self::OTHER]), 'The firewall "other" shares the context of the firewall "main", which has "passkey_phone": add "user_checker: austral.security.user_checker"'];
    yield 'without the user checker' => [new PasskeyKernel(firewalls: ['main' => ['user_checker' => 'security.user_checker']]), 'The firewall "main" has "passkey": add "user_checker: austral.security.user_checker"'];
    yield 'cookies without the version' => [$main(['signature_properties' => ['password', 'isActive']]), 'The firewall "main" has "passkey": add "trustedTokenVersion" to its "remember_me.signature_properties"'];
    yield 'cookies by default' => [$main(null), 'trustedTokenVersion'];
    yield 'cookies in the database without the version' => [$main(['token_provider' => 'test.token_provider']), 'trustedTokenVersion'];
    yield 'cookies of the application' => [$main(['service' => 'test.remember_me']), 'has a "service" of the application'];
    yield 'the same session without the user checker' => [$shared(['remember_me' => self::VERSION]), 'The firewall "other" shares the context of the firewall "main", which has "passkey": add "user_checker: austral.security.user_checker"'];
    yield 'the same session and cookies without the version' => [$shared(['user_checker' => 'austral.security.user_checker']), 'The firewall "other" shares the context of the firewall "main", which has "passkey": add "trustedTokenVersion"'];
  }

  /**
   * testAWrongApplicationDoesNotStart
   *
   * @param PasskeyKernel $kernel
   * @param string        $message
   *
   * @return void
   */
  #[DataProvider('wrongApplications')]
  public function testAWrongApplicationDoesNotStart(PasskeyKernel $kernel, string $message): void
  {
    new Filesystem()->remove($kernel->getCacheDir());

    $this->expectException(InvalidArgumentException::class);
    $this->expectExceptionMessage($message);
    $kernel->boot();
  }

  /**
   * testUnreadableCookiesAreRefused
   * SecurityBundle gives its configuration to the service of the cookies: refused when it is no longer there.
   *
   * @return void
   */
  public function testUnreadableCookiesAreRefused(): void
  {
    $container = new ContainerBuilder();
    $container->setParameter('security.firewalls', ['main']);
    $container->register(PasskeyAuthenticator::class);
    $container->register(PasskeyFactory::AUTHENTICATOR.'main');
    $container->register('security.firewall.map.config.main')->setArguments(['index_1' => 'austral.security.user_checker']);
    $container->register('security.authenticator.manager.main')->setArguments(['index_0' => [new Reference('security.authenticator.remember_me.main')]]);
    $container->register('security.authenticator.remember_me_handler.main');

    $this->expectException(InvalidArgumentException::class);
    $this->expectExceptionMessage('is not known');
    new PasskeyPass()->process($container);
  }

  /**
   * testNothingWithoutPasskeyInTheFirewalls
   *
   * @return void
   */
  public function testNothingWithoutPasskeyInTheFirewalls(): void
  {
    $container = new ContainerBuilder();
    new PasskeyPass()->process($container);
    self::assertSame(['service_container'], array_keys($container->getDefinitions()));

    $container->setParameter('security.firewalls', ['main']);
    $container->register(UserChecker::class);
    new PasskeyPass()->process($container);
    self::assertSame([], $container->getDefinition(UserChecker::class)->getArgument('$versionedFirewalls'), 'The entity is optional.');
  }
}
