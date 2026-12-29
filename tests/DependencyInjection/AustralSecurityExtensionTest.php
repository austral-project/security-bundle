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

use Austral\AdminBundle\AustralAdminBundle;
use Austral\AdminBundle\DependencyInjection\AustralAdminExtension;
use Austral\SecurityBundle\Bridge\Admin\AdminUserAdmin;
use Austral\SecurityBundle\Bridge\Admin\GroupAdmin;
use Austral\SecurityBundle\Bridge\Admin\GroupFormListener;
use Austral\SecurityBundle\Bridge\Admin\ObjectRight\ObjectRightRemovalListener;
use Austral\SecurityBundle\Bridge\Admin\RoleAdmin;
use Austral\SecurityBundle\Bridge\Admin\UserAdmin;
use Austral\SecurityBundle\Bridge\Admin\UserContentLanguageScope;
use Austral\SecurityBundle\Command\PasskeyCommand;
use Austral\SecurityBundle\Command\TwoFactorCommand;
use Austral\SecurityBundle\Command\UserCommand;
use Austral\SecurityBundle\DependencyInjection\AustralSecurityExtension;
use Austral\SecurityBundle\DependencyInjection\Compiler\LoginLinkHandlerPass;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\ObjectRightInterface;
use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\GroupEntityManager;
use Austral\SecurityBundle\EntityManager\ObjectRightEntityManager;
use Austral\SecurityBundle\EntityManager\PasskeyEntityManager;
use Austral\SecurityBundle\EntityManager\RoleEntityManager;
use Austral\SecurityBundle\EntityManager\UserEntityManager;
use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\Listener\LoginConflictListener;
use Austral\SecurityBundle\Listener\PasswordListener;
use Austral\SecurityBundle\LoginLink\LoginLinkRequester;
use Austral\SecurityBundle\Passkey\PasskeyCeremony;
use Austral\SecurityBundle\Passkey\PasskeyChallenges;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Passkey\PhoneGuard;
use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Austral\SecurityBundle\Passkey\PhoneRegistrationManager;
use Austral\SecurityBundle\Password\PasswordResetManager;
use Austral\SecurityBundle\Password\PasswordUpdater;
use Austral\SecurityBundle\Security\PasskeyAuthenticator;
use Austral\SecurityBundle\Security\PhoneLoginAuthenticator;
use Austral\SecurityBundle\Security\RecoveryCodeManager;
use Austral\SecurityBundle\Security\TwoFactorProvider;
use Austral\SecurityBundle\Security\UserChecker;
use Austral\SecurityBundle\Security\UserProvider;
use Austral\SecurityBundle\Security\UserScopes;
use Austral\SecurityBundle\Security\Voter\RootVoter;
use Austral\SecurityBundle\Tests\Fixtures\DoctrineExtensionStub;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\ObjectRight;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Passkey;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\FakeLoginLinkHandler;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyDevice;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use Austral\SecurityBundle\TwoFactor\TwoFactorCipher;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;
use Austral\SecurityBundle\Validator\UniqueLoginValidator;
use PHPUnit\Framework\TestCase;
use Scheb\TwoFactorBundle\DependencyInjection\SchebTwoFactorExtension;
use Scheb\TwoFactorBundle\SchebTwoFactorBundle;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Dumper\PhpDumper;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAccountStatusException;
use Symfony\Component\Security\Core\Role\RoleHierarchy;

final class AustralSecurityExtensionTest extends TestCase
{
  private const array CONFIG = [
    'entities' => ['user' => User::class, 'role' => Role::class, 'group' => Group::class],
    'password_reset' => ['lifetime' => 900, 'request_interval' => 30],
  ];

  private const array PASSKEY = ['entities' => ['passkey' => Passkey::class]];

  /**
   * tearDown
   *
   * @return void
   */
  protected function tearDown(): void
  {
    Request::setTrustedHosts([]);
  }

  public function testTheServicesAreExplicit(): void
  {
    $container = $this->load();

    foreach ($container->getDefinitions() as $id => $definition)
    {
      if (str_starts_with($id, 'Austral\\'))
      {
        self::assertFalse($definition->isAutowired(), "{$id} is autowired.");
        self::assertFalse($definition->isAutoconfigured(), "{$id} is autoconfigured.");
        self::assertFalse($definition->isPublic(), "{$id} is public: only the austral.* aliases are.");
      }
    }
    self::assertSame(['security.voter' => [['priority' => 1000]]], $container->getDefinition(RootVoter::class)->getTags());
    self::assertSame([['event' => 'austral.entity_manager.update', 'method' => 'update']], $container->getDefinition(PasswordListener::class)->getTag('kernel.event_listener'));
    self::assertSame([['command' => 'austral:security:user']], $container->getDefinition(UserCommand::class)->getTag('console.command'));
    self::assertFalse($container->getAlias('austral.security.password.listener')->isPublic());
    self::assertSame([[]], $container->getDefinition(UniqueLoginValidator::class)->getTag('validator.constraint_validator'));
    self::assertSame([['event' => 'onFlush']], $container->getDefinition(LoginConflictListener::class)->getTag('doctrine.event_listener'));
  }

  public function testTheParameters(): void
  {
    $container = $this->load();

    self::assertSame(User::class, $container->getParameter('austral.entity.user.class'));
    self::assertSame(Role::class, $container->getParameter('austral.entity.role.class'));
    self::assertSame(Group::class, $container->getParameter('austral.entity.group.class'));
    self::assertSame(900, $container->getParameter('austral_security.password_reset.lifetime'));
    self::assertSame(30, $container->getParameter('austral_security.password_reset.request_interval'));
    self::assertTrue($container->hasParameter('austral_entity_file.uploads.security_bundle'));
  }

  public function testThePublicServices(): void
  {
    $kit = new SecurityKit();
    $container = $this->load();
    $container->register('security.authenticator.login_link_handler.austral_admin', FakeLoginLinkHandler::class)
      ->addTag(LoginLinkHandlerPass::TAG, ['firewall' => 'austral_admin']);
    $container->addCompilerPass(new LoginLinkHandlerPass());
    $container->compile();
    $container->set('doctrine.orm.entity_manager', $kit->doctrine);
    $container->set('event_dispatcher', $kit->dispatcher);
    $container->set('security.user_password_hasher', $kit->hasher);

    self::assertInstanceOf(UserEntityManager::class, $container->get('austral.entity_manager.user'));
    self::assertSame(User::class, $container->get('austral.entity_manager.user')->getClass());
    self::assertInstanceOf(RoleEntityManager::class, $container->get('austral.entity_manager.role'));
    self::assertInstanceOf(GroupEntityManager::class, $container->get('austral.entity_manager.group'));
    self::assertInstanceOf(UserProvider::class, $container->get('austral.security.user_provider'));
    self::assertInstanceOf(UserChecker::class, $container->get('austral.security.user_checker'));
    self::assertInstanceOf(PasswordUpdater::class, $container->get('austral.security.password_updater'));
    $passwordReset = $container->get('austral.security.password_reset');
    self::assertInstanceOf(PasswordResetManager::class, $passwordReset);
    self::assertSame(900, $passwordReset->getLifetime());
    $loginLink = $container->get('austral.security.login_link');
    self::assertInstanceOf(LoginLinkRequester::class, $loginLink);
    self::assertTrue($loginLink->isEnabled('austral_admin'), 'Enabled by "login_link" in the firewall, nothing to configure.');
  }

  public function testTheScopesOfTheUser(): void
  {
    $container = $this->load();

    $definition = $container->getDefinition(UserScopes::class);
    self::assertSame('security.token_storage', (string) $definition->getArgument('$tokenStorage'));
    self::assertSame([['method' => 'reset']], $definition->getTag('kernel.reset'), 'Read once by request, again in a worker.');
    self::assertFalse($definition->isPublic(), 'Injected by the bundles that restrict their content.');
  }

  public function testAFirewallWithoutLoginLink(): void
  {
    $container = $this->load();
    $container->addCompilerPass(new LoginLinkHandlerPass());
    $container->compile();
    $container->set('doctrine.orm.entity_manager', new SecurityKit()->doctrine);
    $container->set('event_dispatcher', new SecurityKit()->dispatcher);

    $loginLink = $container->get('austral.security.login_link');
    self::assertInstanceOf(LoginLinkRequester::class, $loginLink);
    self::assertFalse($loginLink->isEnabled('austral_admin'));
  }

  public function testTheInterfacesAreResolvedToTheEntitiesOfTheApplication(): void
  {
    $container = new ContainerBuilder();
    $container->registerExtension(new DoctrineExtensionStub());
    $container->prependExtensionConfig('austral_security', self::CONFIG);

    new AustralSecurityExtension()->prepend($container);

    self::assertSame([['orm' => ['resolve_target_entities' => [
      UserInterface::class => User::class,
      RoleInterface::class => Role::class,
      GroupInterface::class => Group::class,
    ]]]], $container->getExtensionConfig('doctrine'));
  }

  public function testNothingIsPrependedWithoutDoctrine(): void
  {
    $container = new ContainerBuilder();
    new AustralSecurityExtension()->prepend($container);

    self::assertSame([], $container->getExtensionConfig('doctrine'));
  }

  public function testTheBridgeWithAdminBundleIsLoadedWhenTheBundleIsEnabled(): void
  {
    self::assertFalse($this->load()->hasDefinition(UserAdmin::class));

    $container = $this->load([], ['AustralAdminBundle' => AustralAdminBundle::class]);
    foreach ([UserAdmin::class, AdminUserAdmin::class, GroupAdmin::class, RoleAdmin::class] as $id)
    {
      self::assertTrue($container->getDefinition($id)->hasTag('austral.admin'), $id);
    }
    self::assertTrue($container->getDefinition(UserContentLanguageScope::class)->hasTag('austral.admin.content_language_scope'));
    self::assertTrue($container->getDefinition(GroupFormListener::class)->hasTag('kernel.event_listener'));
  }

  public function testTheModulesOfTheBridgeArePrepended(): void
  {
    $container = new ContainerBuilder();
    new AustralSecurityExtension()->prepend($container);
    self::assertSame([], $container->getExtensionConfig('austral_admin'), 'Nothing without admin-bundle.');

    $container->registerExtension(new AustralAdminExtension());
    new AustralSecurityExtension()->prepend($container);
    $modules = $container->getExtensionConfig('austral_admin')[0]['modules'] ?? [];
    self::assertSame(['admin-user', 'user', 'group', 'role'], array_keys($modules['security']['children'] ?? []));
    self::assertSame(UserAdmin::class, $modules['security']['children']['user']['class'] ?? null);
  }

  /**
   * testTheObjectRightsNeedTheirEntity
   *
   * @return void
   */
  public function testTheObjectRightsNeedTheirEntity(): void
  {
    $bundles = ['AustralAdminBundle' => AustralAdminBundle::class];
    $container = $this->load([], $bundles);
    self::assertFalse($container->hasDefinition(ObjectRightEntityManager::class), 'The default class does not exist in this application.');
    self::assertFalse($container->hasAlias('austral.entity_manager.object_right'));
    self::assertFalse($container->hasDefinition(ObjectRightRemovalListener::class));

    $config = ['entities' => ['object_right' => ObjectRight::class]];
    $container = $this->load($config, $bundles);
    self::assertTrue($container->getAlias('austral.entity_manager.object_right')->isPublic());
    self::assertSame([['event' => 'onFlush']], $container->getDefinition(ObjectRightRemovalListener::class)->getTag('doctrine.event_listener'));
    self::assertFalse($this->load($config)->hasDefinition(ObjectRightRemovalListener::class), 'Nothing in the admin without admin-bundle.');

    $container = new ContainerBuilder();
    $container->registerExtension(new DoctrineExtensionStub());
    $container->prependExtensionConfig('austral_security', array_merge_recursive(self::CONFIG, $config));
    new AustralSecurityExtension()->prepend($container);
    self::assertSame(ObjectRight::class, $container->getExtensionConfig('doctrine')[0]['orm']['resolve_target_entities'][ObjectRightInterface::class] ?? null);
  }

  /**
   * testNoTwoFactorServiceWithoutSchebTwoFactorBundle
   *
   * @return void
   */
  public function testNoTwoFactorServiceWithoutSchebTwoFactorBundle(): void
  {
    $container = $this->load();
    foreach ([TwoFactorManager::class, TwoFactorStorage::class, TwoFactorCipher::class, TwoFactorProvider::class, RecoveryCodeManager::class, TwoFactorCommand::class] as $id)
    {
      self::assertFalse($container->hasDefinition($id), $id);
    }
    self::assertFalse($container->hasAlias('austral.security.two_factor'));
    self::assertTrue($container->hasDefinition(RootVoter::class));
  }

  /**
   * testTheKeyOfTheEnvironmentWithoutSchebTwoFactorBundle
   * The recipe gives the key by an environment variable: Symfony refuses the variables that nothing uses.
   *
   * @return void
   */
  public function testTheKeyOfTheEnvironmentWithoutSchebTwoFactorBundle(): void
  {
    $container = new ContainerBuilder(new EnvPlaceholderParameterBag(['kernel.bundles' => []]));
    foreach (['doctrine.orm.entity_manager', 'event_dispatcher', 'security.user_password_hasher'] as $id)
    {
      $container->setDefinition($id, new Definition()->setSynthetic(true)->setPublic(true));
    }
    $container->registerExtension(new AustralSecurityExtension());
    $container->loadFromExtension('austral_security', self::CONFIG + ['two_factor' => [
      'encryption_key' => '%env(default::AUSTRAL_TWO_FACTOR_KEY)%',
      'issuer' => '%env(AUSTRAL_TWO_FACTOR_ISSUER)%',
    ]]);
    $container->compile();

    self::assertIsString(new PhpDumper($container)->dump());
    self::assertFalse($container->has('austral.security.two_factor'));
  }

  /**
   * testTheLoginLinkHasTheIntervalOfThePasswordReset
   *
   * @return void
   */
  public function testTheLoginLinkHasTheIntervalOfThePasswordReset(): void
  {
    $kit = new SecurityKit();
    $kit->user();
    $requested = 0;
    $kit->dispatcher->addListener(SecurityEvents::LOGIN_LINK_REQUESTED, static function () use (&$requested): void {
      ++$requested;
    });
    $clock = new MockClock('2026-12-24 10:00:00');
    $container = $this->load();
    foreach (['cache.app', 'clock'] as $id)
    {
      $container->setDefinition($id, new Definition()->setSynthetic(true)->setPublic(true));
    }
    $container->register('login_link_handler', FakeLoginLinkHandler::class)->addTag(LoginLinkHandlerPass::TAG, ['firewall' => 'main']);
    $container->addCompilerPass(new LoginLinkHandlerPass());
    $container->compile();
    $container->set('doctrine.orm.entity_manager', $kit->doctrine);
    $container->set('event_dispatcher', $kit->dispatcher);
    $container->set('cache.app', new ArrayAdapter(clock: $clock));
    $container->set('clock', $clock);
    $loginLink = $container->get('austral.security.login_link');
    self::assertInstanceOf(LoginLinkRequester::class, $loginLink);

    $loginLink->request('main', 'jane@austral.dev');
    $clock->sleep(29);
    $loginLink->request('main', 'jane@austral.dev');
    self::assertSame(1, $requested);
    $clock->sleep(1);
    $loginLink->request('main', 'jane@austral.dev');
    self::assertSame(2, $requested, 'password_reset.request_interval: 30 seconds.');
  }

  /**
   * testTheTwoFactorServicesWithSchebTwoFactorBundle
   *
   * @return void
   */
  public function testTheTwoFactorServicesWithSchebTwoFactorBundle(): void
  {
    $kit = new SecurityKit();
    $container = $this->load(['two_factor' => [
      'methods' => ['totp'],
      'issuer' => 'My site',
      'encryption_key' => SecurityKit::ENCRYPTION_KEY,
      'required_roles' => [UserInterface::ROLE_USER_ACCESS],
      'recovery_codes' => 3,
      'email_code' => ['lifetime' => 300, 'interval' => 30],
      'attempts' => ['limit' => 1, 'interval' => 60],
    ]], ['SchebTwoFactorBundle' => SchebTwoFactorBundle::class]);

    self::assertSame([['alias' => 'austral']], $container->getDefinition(TwoFactorProvider::class)->getTag('scheb_two_factor.provider'));
    self::assertSame([['command' => TwoFactorCommand::NAME]], $container->getDefinition(TwoFactorCommand::class)->getTag('console.command'));
    $definition = $container->getDefinition(TwoFactorManager::class);
    self::assertSame([300, 30, 1, 60], [$definition->getArgument('$emailCodeLifetime'), $definition->getArgument('$emailCodeInterval'), $definition->getArgument('$attemptsLimit'), $definition->getArgument('$attemptsInterval')]);
    foreach ([TwoFactorManager::class, TwoFactorStorage::class, TwoFactorCipher::class, TwoFactorProvider::class, RecoveryCodeManager::class, TwoFactorCommand::class] as $id)
    {
      $service = $container->getDefinition($id);
      self::assertFalse($service->isAutowired() || $service->isAutoconfigured() || $service->isPublic(), $id);
    }

    foreach (['security.role_hierarchy', 'clock', 'scheb_two_factor.security.form_renderer'] as $id)
    {
      $container->setDefinition($id, new Definition()->setSynthetic(true)->setPublic(true));
    }
    $clock = new MockClock('2026-12-22 10:00:00');
    $container->compile();
    $container->set('doctrine.orm.entity_manager', $kit->doctrine);
    $container->set('event_dispatcher', $kit->dispatcher);
    $container->set('security.role_hierarchy', new RoleHierarchy([]));
    $container->set('clock', $clock);
    $twoFactor = $container->get('austral.security.two_factor');
    self::assertInstanceOf(TwoFactorManager::class, $twoFactor);

    $user = $kit->user();
    self::assertSame(['totp'], $twoFactor->getMethods());
    self::assertTrue($twoFactor->isSetupRequired($user));
    $setup = $twoFactor->startTotp($user);
    self::assertStringContainsString('issuer=My%20site', $setup->uri);
    self::assertCount(3, $twoFactor->confirm($user, TwoFactorManager::METHOD_TOTP, $kit->totp($setup->secret, $clock)));
  }

  /**
   * testThePasskeysNeedTheirEntity
   *
   * @return void
   */
  public function testThePasskeysNeedTheirEntity(): void
  {
    $services = [PasskeyEntityManager::class, PasskeyCeremony::class, PasskeyChallenges::class, PasskeyManager::class, PasskeyAuthenticator::class, PhoneGuard::class, PhoneLoginManager::class, PhoneRegistrationManager::class, PhoneLoginAuthenticator::class, PasskeyCommand::class];
    $container = $this->load([], ['SchebTwoFactorBundle' => SchebTwoFactorBundle::class]);
    foreach ($services as $id)
    {
      self::assertFalse($container->hasDefinition($id), "{$id}: the default class does not exist in this application.");
    }
    self::assertFalse($container->hasAlias('austral.security.passkey'));
    self::assertFalse($container->hasAlias('austral.security.phone_login'));
    self::assertFalse($container->hasAlias('austral.security.phone_registration'));
    self::assertFalse($container->hasAlias('austral.entity_manager.passkey'));

    $container = $this->load(self::PASSKEY);
    foreach ([...$services, TwoFactorStorage::class] as $id)
    {
      $service = $container->getDefinition($id);
      self::assertFalse($service->isAutowired() || $service->isAutoconfigured() || $service->isPublic(), $id);
    }
    self::assertTrue($container->getAlias('austral.security.passkey')->isPublic());
    self::assertTrue($container->getAlias('austral.security.phone_login')->isPublic());
    self::assertTrue($container->getAlias('austral.security.phone_registration')->isPublic());
    self::assertTrue($container->getAlias('austral.entity_manager.passkey')->isPublic());
    self::assertSame([['command' => PasskeyCommand::NAME]], $container->getDefinition(PasskeyCommand::class)->getTag('console.command'));
    self::assertFalse($container->hasDefinition(TwoFactorManager::class), 'Without SchebTwoFactorBundle.');

    $container = new ContainerBuilder();
    $container->registerExtension(new DoctrineExtensionStub());
    $container->prependExtensionConfig('austral_security', array_merge_recursive(self::CONFIG, self::PASSKEY));
    new AustralSecurityExtension()->prepend($container);
    self::assertSame(Passkey::class, $container->getExtensionConfig('doctrine')[0]['orm']['resolve_target_entities'][PasskeyInterface::class] ?? null);
  }

  /**
   * testThePasskeysWithoutSchebTwoFactorBundle
   *
   * @return void
   */
  public function testThePasskeysWithoutSchebTwoFactorBundle(): void
  {
    $kit = new SecurityKit();
    $user = $kit->user('jane@austral.test');
    $container = $this->compilePasskeys($kit, $this->load(self::PASSKEY + ['passkey' => ['relying_party_id' => 'www.austral.test', 'relying_party_name' => 'My site']]));
    $passkeys = $container->get('austral.security.passkey');
    self::assertInstanceOf(PasskeyManager::class, $passkeys);

    Request::setTrustedHosts(['^www\\.austral\\.test$']);
    $request = Request::create('https://www.austral.test/');
    $request->setSession(new Session(new MockArraySessionStorage()));
    $options = $passkeys->startRegistration($user, $request);
    self::assertSame(['id' => 'www.austral.test', 'name' => 'My site'], json_decode($options, true)['rp']);
    $passkeys->register($user, $request, new PasskeyDevice('https://www.austral.test')->create($options), 'Phone');
    self::assertTrue($passkeys->hasPasskey($user));
    $checker = $container->get('austral.security.user_checker');
    self::assertInstanceOf(UserChecker::class, $checker);
    $checker->checkPostAuth($user);
  }

  /**
   * testTheLoginWithAPhone
   *
   * @return void
   */
  public function testTheLoginWithAPhone(): void
  {
    foreach ([[[], 120, true], [['passkey' => ['phone' => ['lifetime' => 90, 'unlock_network' => false]]], 90, false]] as [$config, $lifetime, $isUnlockAllowed])
    {
      $kit = new SecurityKit();
      $user = $kit->user('jane@austral.test');
      $container = $this->compilePasskeys($kit, $this->load(self::PASSKEY + $config));
      $phoneLogins = $container->get('austral.security.phone_login');
      self::assertInstanceOf(PhoneLoginManager::class, $phoneLogins);
      self::assertSame($isUnlockAllowed, $phoneLogins->isUnlockAllowed());
      $request = Request::create('https://www.austral.test/');
      $request->setSession(new Session(new MockArraySessionStorage()));
      $login = $phoneLogins->start($request);
      self::assertSame($lifetime, $login->expiresAt->getTimestamp() - $login->createdAt->getTimestamp());

      $registrations = $container->get('austral.security.phone_registration');
      self::assertInstanceOf(PhoneRegistrationManager::class, $registrations);
      $registration = $registrations->start($request, $user);
      self::assertSame($lifetime, $registration->expiresAt->getTimestamp() - $login->createdAt->getTimestamp());
      $request->server->set('REMOTE_ADDR', '11.22.33.44');
      self::assertSame($isUnlockAllowed, $registrations->isAccepted($registration, $request), 'The first address was not reliable.');
    }
  }

  /**
   * testThePasskeysWithSchebTwoFactorBundle
   *
   * @return void
   */
  public function testThePasskeysWithSchebTwoFactorBundle(): void
  {
    $kit = new SecurityKit();
    $user = $kit->user('jane@austral.test');
    $container = $this->load(self::PASSKEY + ['two_factor' => ['required_roles' => [UserInterface::ROLE_USER_ACCESS]]], ['SchebTwoFactorBundle' => SchebTwoFactorBundle::class]);
    foreach (['security.role_hierarchy', 'scheb_two_factor.security.form_renderer'] as $id)
    {
      $container->setDefinition($id, new Definition()->setSynthetic(true)->setPublic(true));
    }
    $container = $this->compilePasskeys($kit, $container);
    $container->set('security.role_hierarchy', new RoleHierarchy([]));
    $twoFactor = $container->get('austral.security.two_factor');
    $checker = $container->get('austral.security.user_checker');
    self::assertInstanceOf(TwoFactorManager::class, $twoFactor);
    self::assertInstanceOf(UserChecker::class, $checker);

    self::assertTrue($twoFactor->isSetupRequired($user));
    $checker->checkPostAuth($user);
    $kit->passkey($user);
    self::assertFalse($twoFactor->isSetupRequired($user));
    $this->expectException(CustomUserMessageAccountStatusException::class);
    $checker->checkPostAuth($user);
  }

  /**
   * testTheDomainOfTheEnvironmentWithoutTheEntityOfThePasskeys
   * Symfony refuses the variables that nothing uses.
   *
   * @return void
   */
  public function testTheDomainOfTheEnvironmentWithoutTheEntityOfThePasskeys(): void
  {
    $container = new ContainerBuilder(new EnvPlaceholderParameterBag(['kernel.bundles' => []]));
    foreach (['doctrine.orm.entity_manager', 'event_dispatcher', 'security.user_password_hasher'] as $id)
    {
      $container->setDefinition($id, new Definition()->setSynthetic(true)->setPublic(true));
    }
    $container->registerExtension(new AustralSecurityExtension());
    $container->loadFromExtension('austral_security', self::CONFIG + ['passkey' => [
      'relying_party_id' => '%env(default::AUSTRAL_PASSKEY_DOMAIN)%',
      'relying_party_name' => '%env(AUSTRAL_PASSKEY_NAME)%',
    ]]);
    $container->compile();

    self::assertIsString(new PhpDumper($container)->dump());
    self::assertFalse($container->has('austral.security.passkey'));
  }

  /**
   * testTheRecoveryCodesAndTheTrustedDevicesArePrepended
   *
   * @return void
   */
  public function testTheRecoveryCodesAndTheTrustedDevicesArePrepended(): void
  {
    $container = new ContainerBuilder();
    new AustralSecurityExtension()->prepend($container);
    self::assertSame([], $container->getExtensionConfig('scheb_two_factor'), 'Nothing without SchebTwoFactorBundle.');

    $container->registerExtension(new SchebTwoFactorExtension());
    $container->prependExtensionConfig('scheb_two_factor', ['trusted_device' => ['lifetime' => 86400]]);
    new AustralSecurityExtension()->prepend($container);
    self::assertSame([
      ['backup_codes' => ['enabled' => true, 'manager' => RecoveryCodeManager::class], 'trusted_device' => ['enabled' => true, 'lifetime' => 2592000]],
      ['trusted_device' => ['lifetime' => 86400]],
    ], $container->getExtensionConfig('scheb_two_factor'), 'Before the configuration of the application, that wins.');
  }

  /**
   * compilePasskeys
   *
   * @param SecurityKit      $kit
   * @param ContainerBuilder $container
   *
   * @return ContainerBuilder With the database of the kit
   */
  private function compilePasskeys(SecurityKit $kit, ContainerBuilder $container): ContainerBuilder
  {
    $container->setDefinition('clock', new Definition()->setSynthetic(true)->setPublic(true));
    $container->register('cache.app', ArrayAdapter::class);
    $container->compile();
    $container->set('doctrine.orm.entity_manager', $kit->doctrine);
    $container->set('event_dispatcher', $kit->dispatcher);
    $container->set('clock', new MockClock('2026-12-28 10:00:00'));

    return $container;
  }

  /**
   * @param array<string, mixed>        $config
   * @param array<string, class-string> $bundles
   */
  private function load(array $config = [], array $bundles = []): ContainerBuilder
  {
    $container = new ContainerBuilder();
    $container->setParameter('kernel.bundles', $bundles);
    foreach (['doctrine.orm.entity_manager', 'event_dispatcher', 'security.user_password_hasher'] as $id)
    {
      $container->setDefinition($id, new Definition()->setSynthetic(true)->setPublic(true));
    }
    new AustralSecurityExtension()->load([self::CONFIG, $config], $container);

    return $container;
  }
}
