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

namespace Austral\SecurityBundle\Tests\Fixtures;

use Austral\EntityBundle\AustralEntityBundle;
use Austral\EntityFileBundle\AustralEntityFileBundle;
use Austral\SecurityBundle\AustralSecurityBundle;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Austral\SecurityBundle\Security\PasskeyAuthenticator;
use Austral\SecurityBundle\Security\PhoneLoginAuthenticator;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Passkey;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\ToolsBundle\AustralToolsBundle;
use Composer\InstalledVersions;
use Doctrine\Bundle\DoctrineBundle\DoctrineBundle;
use Scheb\TwoFactorBundle\SchebTwoFactorBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\Authentication\RememberMe\InMemoryTokenProvider;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;

/**
 * Application of the functional tests of the passkeys, without the admin: a firewall with every way to log in, a firewall
 * without session (/api) and pages that answer in JSON. The two-factor authentication is required for ROLE_ADMIN_ACCESS.
 */
final class PasskeyKernel extends Kernel
{
  use MicroKernelTrait;

  /**
   * Failed logins of an account before the login throttling.
   */
  public const int MAX_ATTEMPTS = 3;

  /**
   * PasskeyKernel constructor
   *
   * @param bool                                $entity    False: an application without the entity of the passkeys
   * @param bool                                $twoFactor False: an application without SchebTwoFactorBundle
   * @param array<string, array<string, mixed>> $firewalls Options that replace those of a firewall, or other firewalls
   */
  public function __construct(
    private readonly bool $entity = true,
    private readonly bool $twoFactor = true,
    private readonly array $firewalls = [],
  ) {
    parent::__construct('test', false);
  }

  /**
   * {@inheritDoc}
   */
  public function registerBundles(): iterable
  {
    yield new FrameworkBundle();
    yield new SecurityBundle();
    if ($this->twoFactor)
    {
      yield new SchebTwoFactorBundle();
    }
    yield new TwigBundle();
    yield new DoctrineBundle();
    yield new AustralToolsBundle();
    yield new AustralEntityBundle();
    yield new AustralEntityFileBundle();
    yield new AustralSecurityBundle();
  }

  /**
   * {@inheritDoc}
   */
  public function getProjectDir(): string
  {
    return \dirname(__DIR__, 2);
  }

  /**
   * {@inheritDoc}
   */
  public function getCacheDir(): string
  {
    return sys_get_temp_dir().'/austral-security-passkey-tests/'.md5(serialize([$this->entity, $this->twoFactor, $this->firewalls]));
  }

  /**
   * {@inheritDoc}
   */
  public function getLogDir(): string
  {
    return sys_get_temp_dir().'/austral-security-passkey-tests/logs';
  }

  /**
   * login
   * The page of the login and the one of the two-factor code, with the error of the last one.
   *
   * @return JsonResponse
   */
  public function login(): JsonResponse
  {
    /** @var AuthenticationUtils $utils */
    $utils = $this->getContainer()->get('test.authentication_utils');

    return new JsonResponse(['error' => $utils->getLastAuthenticationError()?->getMessageKey()]);
  }

  /**
   * options
   *
   * @param Request $request
   *
   * @return JsonResponse
   */
  public function options(Request $request): JsonResponse
  {
    /** @var CsrfTokenManagerInterface $csrf */
    $csrf = $this->getContainer()->get('test.csrf');

    return new JsonResponse(['options' => $this->passkeys()->startLogin($request), 'csrf' => $csrf->getToken(PasskeyAuthenticator::CSRF_TOKEN_ID)->getValue()]);
  }

  /**
   * phone
   * The page of a computer that logs in with a phone: starts a login.
   *
   * @param Request $request
   *
   * @return JsonResponse
   */
  public function phone(Request $request): JsonResponse
  {
    /** @var CsrfTokenManagerInterface $csrf */
    $csrf = $this->getContainer()->get('test.csrf');
    /** @var PhoneLoginManager $phoneLogins */
    $phoneLogins = $this->getContainer()->get('austral.security.phone_login');
    $login = $phoneLogins->start($request);

    return new JsonResponse(['id' => $login->id, 'number' => $login->number, 'csrf' => $csrf->getToken(PhoneLoginAuthenticator::CSRF_TOKEN_ID)->getValue()]);
  }

  /**
   * add
   * GET gives the options, POST saves the passkey of the current user.
   *
   * @param Request $request
   *
   * @return JsonResponse
   */
  public function add(Request $request): JsonResponse
  {
    $user = $this->security()->getUser();
    \assert($user instanceof User);
    if (!$request->isMethod('POST'))
    {
      return new JsonResponse(['options' => $this->passkeys()->startRegistration($user, $request)]);
    }
    try
    {
      return new JsonResponse(['id' => $this->passkeys()->register($user, $request, $request->request->getString('response'), 'Phone')->getId()]);
    }
    catch (InvalidPasskeyException $exception)
    {
      return new JsonResponse(['error' => $exception->getMessage()], 400);
    }
  }

  /**
   * account
   *
   * @return JsonResponse
   */
  public function account(): JsonResponse
  {
    $token = $this->security()->getToken();

    return new JsonResponse(['user' => $token?->getUser() instanceof User ? $token->getUser()->getEmail() : null] + $this->describe($token));
  }

  /**
   * loginByCode
   * The application logs the user in itself, with the authenticator of the passkeys or the one of the URL.
   *
   * @param Request $request
   *
   * @return JsonResponse
   */
  public function loginByCode(Request $request): JsonResponse
  {
    $user = $this->security()->getUser();
    \assert($user instanceof User);
    $this->security()->login($user, $request->query->getString('authenticator', 'passkey'), 'main');

    return new JsonResponse($this->describe($this->security()->getToken()));
  }

  /**
   * {@inheritDoc}
   */
  protected function configureContainer(ContainerBuilder $container, LoaderInterface $loader): void
  {
    $loader->load(function (ContainerBuilder $container): void {
      $container->loadFromExtension('framework', [
        'secret' => 'test',
        'test' => true,
        'http_method_override' => false,
        'handle_all_throwables' => true,
        'php_errors' => ['log' => true],
        'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
        'csrf_protection' => true,
        'property_access' => true,
        'rate_limiter' => true,
        'router' => ['utf8' => true],
      ]);
      $container->loadFromExtension('twig', ['strict_variables' => true]);
      $container->loadFromExtension('doctrine', [
        'dbal' => ['driver' => 'pdo_sqlite', 'memory' => true],
        'orm' => self::nativeLazyObjects() + [
          'mappings' => ['Test' => ['type' => 'attribute', 'dir' => __DIR__.'/Entity', 'prefix' => 'Austral\SecurityBundle\Tests\Fixtures\Entity', 'is_bundle' => false]],
        ],
      ]);
      $container->loadFromExtension('austral_security', [
        'entities' => ['user' => User::class, 'role' => Role::class, 'group' => Group::class] + ($this->entity ? ['passkey' => Passkey::class] : []),
        'two_factor' => ['encryption_key' => SecurityKit::ENCRYPTION_KEY, 'required_roles' => [UserInterface::ROLE_ADMIN_ACCESS]],
      ]);
      $container->loadFromExtension('security', [
        'role_hierarchy' => [
          UserInterface::ROLE_ADMIN_ACCESS => [UserInterface::ROLE_USER_ACCESS],
          UserInterface::ROLE_ROOT => [UserInterface::ROLE_ADMIN_ACCESS, 'ROLE_ALLOWED_TO_SWITCH'],
        ],
        'password_hashers' => [UserInterface::class => 'plaintext'],
        'providers' => ['austral_security_user' => ['id' => 'austral.security.user_provider']],
        'firewalls' => $this->mergeFirewalls([
          'api' => [
            'pattern' => '^/api',
            'stateless' => true,
            'provider' => 'austral_security_user',
            'user_checker' => 'austral.security.user_checker',
            'http_basic' => null,
          ],
          'main' => [
            'lazy' => true,
            'provider' => 'austral_security_user',
            'user_checker' => 'austral.security.user_checker',
            'form_login' => ['login_path' => 'app_login', 'check_path' => 'app_login', 'default_target_path' => 'app_account'],
            'passkey' => ['login_path' => 'app_login', 'check_path' => 'app_login_passkey', 'default_target_path' => 'app_account'],
            'passkey_phone' => ['login_path' => 'app_login', 'check_path' => 'app_login_phone_check', 'default_target_path' => 'app_account'],
            'login_link' => ['check_route' => 'app_login_link', 'signature_properties' => ['id', 'password'], 'default_target_path' => 'app_account'],
            'login_throttling' => ['max_attempts' => self::MAX_ATTEMPTS],
            'remember_me' => ['signature_properties' => ['password', 'isActive', 'trustedTokenVersion']],
            'switch_user' => true,
            'logout' => ['path' => '/logout'],
          ] + ($this->twoFactor ? ['two_factor' => ['auth_form_path' => 'app_two_factor', 'check_path' => 'app_two_factor_check', 'default_target_path' => 'app_account']] : []),
        ]),
        'access_control' => [
          ['path' => '^(/other)?/login', 'roles' => 'PUBLIC_ACCESS'],
          ['path' => '^/two-factor', 'roles' => 'IS_AUTHENTICATED_2FA_IN_PROGRESS'],
          ['path' => '^/', 'roles' => 'ROLE_USER_ACCESS'],
        ],
      ]);
      $container->setAlias('test.authentication_utils', AuthenticationUtils::class)->setPublic(true);
      $container->setAlias('test.csrf', 'security.csrf.token_manager')->setPublic(true);
      $container->setAlias('test.security', 'security.helper')->setPublic(true);
      $container->setAlias('test.rate_limiter', 'cache.rate_limiter')->setPublic(true);
      $container->setAlias('test.login_link', 'security.authenticator.login_link_handler.main')->setPublic(true);
      $container->register('test.token_provider', InMemoryTokenProvider::class);
      $container->register('logger', LoggerCollector::class)->setPublic(true);
    });
  }

  /**
   * configureRoutes
   *
   * @param RoutingConfigurator $routes
   *
   * @return void
   */
  protected function configureRoutes(RoutingConfigurator $routes): void
  {
    $routes->add('app_login', '/login')->controller('kernel::login');
    $routes->add('app_login_passkey', '/login/passkey');
    $routes->add('app_login_options', '/login/options')->controller('kernel::options');
    $routes->add('app_login_phone', '/login/phone')->controller('kernel::phone');
    $routes->add('app_login_phone_check', '/login/phone/check');
    $routes->add('app_login_link', '/login/link');
    $routes->add('app_two_factor', '/two-factor')->controller('kernel::login');
    $routes->add('app_two_factor_check', '/two-factor/check');
    $routes->add('app_account', '/account')->controller('kernel::account');
    $routes->add('app_passkey_add', '/account/passkey')->controller('kernel::add');
    $routes->add('app_login_by_code', '/account/login')->controller('kernel::loginByCode');
    $routes->add('app_other', '/other/account')->controller('kernel::account');
    $routes->add('app_other_login', '/other/login')->controller('kernel::login');
    $routes->add('app_api', '/api/account')->controller('kernel::account');
  }

  /**
   * mergeFirewalls
   * The other firewalls come first: "main" matches every page.
   *
   * @param array<string, array<string, mixed>> $firewalls
   *
   * @return array<string, array<string, mixed>>
   */
  private function mergeFirewalls(array $firewalls): array
  {
    $merged = array_diff_key($this->firewalls, $firewalls);
    foreach ($firewalls as $name => $options)
    {
      $merged[$name] = array_replace($options, $this->firewalls[$name] ?? []);
    }

    return $merged;
  }

  /**
   * describe
   *
   * @param TokenInterface|null $token
   *
   * @return array{token: string|null, passkey: bool}
   */
  private function describe(?TokenInterface $token): array
  {
    return ['token' => null !== $token ? new \ReflectionClass($token)->getShortName() : null, 'passkey' => true === $token?->hasAttribute(PasskeyAuthenticator::ATTRIBUTE)];
  }

  /**
   * passkeys
   *
   * @return PasskeyManager
   */
  private function passkeys(): PasskeyManager
  {
    /** @var PasskeyManager $passkeys */
    $passkeys = $this->getContainer()->get('austral.security.passkey');

    return $passkeys;
  }

  /**
   * security
   *
   * @return Security
   */
  private function security(): Security
  {
    /** @var Security $security */
    $security = $this->getContainer()->get('test.security');

    return $security;
  }

  /**
   * nativeLazyObjects
   * An option of DoctrineBundle 2.x, always on (option deprecated) from 3.1.
   *
   * @return array<string, bool>
   */
  private static function nativeLazyObjects(): array
  {
    $version = InstalledVersions::getVersion('doctrine/doctrine-bundle') ?? '0';

    return version_compare($version, '3.1', '>=') ? [] : ['enable_native_lazy_objects' => true];
  }
}
