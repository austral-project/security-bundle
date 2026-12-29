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

namespace Austral\SecurityBundle\Tests\Security;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\UserEntityManager;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\LoggerCollector;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyDevice;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyKernel;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\ErrorHandler\ErrorHandler;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Security\Http\LoginLink\LoginLinkHandlerInterface;

/**
 * The logins in a real application (PasskeyKernel): jane is an administrator, who must have the two-factor authentication;
 * bob is a user without this obligation. Each browser() is another device, with its own session.
 */
final class PasskeyLoginTest extends KernelTestCase
{
  private const string JANE = 'jane@austral.test';
  private const string BOB = 'bob@austral.test';
  private const string PASSKEY_REQUIRED = 'Log in with your passkey.';
  private const string INVALID_PASSKEY = 'Invalid passkey.';
  private const string INVALID_PHONE_LOGIN = 'The login with the passkey of your phone was not accepted.';

  /**
   * Public address of the devices.
   */
  private const string IP = '11.22.33.44';

  /**
   * {@inheritDoc}
   */
  public static function setUpBeforeClass(): void
  {
    // Without debug, Symfony does not see that the configuration changed
    new Filesystem()->remove(\dirname(new PasskeyKernel()->getCacheDir()));
  }

  /**
   * {@inheritDoc}
   *
   * @param array<string, mixed> $options
   */
  protected static function createKernel(array $options = []): KernelInterface
  {
    return new PasskeyKernel(twoFactor: $options['two_factor'] ?? true, firewalls: $options['firewalls'] ?? []);
  }

  /**
   * {@inheritDoc}
   */
  protected function setUp(): void
  {
    $this->start();
  }

  /**
   * testALoginWithAPasskey
   *
   * @return void
   */
  public function testALoginWithAPasskey(): void
  {
    foreach ([self::JANE, self::BOB] as $email)
    {
      $device = $this->addPasskey($email);
      $browser = $this->browser();
      self::assertNull($this->loginWithPasskey($browser, $device));
      self::assertSame(['user' => $email, 'token' => 'PostAuthenticationToken', 'passkey' => true], $this->account($browser));
    }
    self::assertSame('', $this->warnings());
  }

  /**
   * testTheTwoFactorCodeIsAskedAfterThePasswordOnly
   *
   * @return void
   */
  public function testTheTwoFactorCodeIsAskedAfterThePasswordOnly(): void
  {
    foreach ([self::JANE, self::BOB] as $email)
    {
      $device = $this->addPasskey($email);
      $secret = $this->enableTwoFactor($email);

      $browser = $this->browser();
      self::assertNull($this->loginWithPasskey($browser, $device));
      self::assertSame($email, $this->account($browser)['user'] ?? null, 'No code after a passkey.');

      $browser = $this->browser();
      self::assertNull($this->loginWithPassword($browser, $email), 'The password is accepted: a method is configured.');
      self::assertNull($this->account($browser));
      self::assertStringEndsWith('/two-factor', $this->location($browser), 'The code is asked.');
      $browser->request('GET', '/two-factor');
      $browser->request('POST', '/two-factor/check', ['_auth_code' => '000']);
      self::assertNull($this->account($browser));
      $browser->request('POST', '/two-factor/check', ['_auth_code' => TOTP::createFromSecret($secret)->at(time() + 30)]);
      self::assertSame(['user' => $email, 'token' => 'UsernamePasswordToken', 'passkey' => false], $this->account($browser));
    }
  }

  /**
   * testAnInvalidCsrfTokenIsRefused
   *
   * @return void
   */
  public function testAnInvalidCsrfTokenIsRefused(): void
  {
    $device = $this->addPasskey(self::BOB);
    foreach (['wrong', '', null, ['x']] as $token)
    {
      $browser = $this->browser();
      $response = $device->get($this->options($browser)['options']);
      $browser->request('POST', '/login/passkey', ['_passkey' => $response, '_csrf_token' => $token]);
      self::assertSame('Invalid CSRF token.', $this->loginError($browser));
      self::assertNull($this->account($browser));
      $this->clearThrottling();
    }
  }

  /**
   * testOnlyAPostLogsIn
   *
   * @return void
   */
  public function testOnlyAPostLogsIn(): void
  {
    $device = $this->addPasskey(self::BOB);
    $browser = $this->browser();
    foreach (['GET', 'PUT'] as $method)
    {
      $values = $this->options($browser);
      $browser->request($method, '/login/passkey', ['_passkey' => $device->get($values['options']), '_csrf_token' => $values['csrf']]);
      self::assertSame(404, $browser->getResponse()->getStatusCode(), $method);
      self::assertNull($this->account($browser));
    }
    // The same fields in the URL
    $values = $this->options($browser);
    $browser->request('POST', '/login/passkey?'.http_build_query(['_passkey' => $device->get($values['options']), '_csrf_token' => $values['csrf']]));
    self::assertNull($this->account($browser));
  }

  /**
   * invalidResponses
   *
   * @return iterable<string, array{\Closure(PasskeyDevice, string): mixed}>
   */
  public static function invalidResponses(): iterable
  {
    yield 'the user is not verified' => [static function (PasskeyDevice $device, string $options): string {
      $device->userVerified = false;

      return $device->get($options);
    }];
    yield 'another site' => [static function (PasskeyDevice $device, string $options): string {
      $device->origin = 'https://www.austral-other.test';

      return $device->get($options);
    }];
    yield 'another user' => [static function (PasskeyDevice $device, string $options): string {
      $device->userHandle = 'other';

      return $device->get($options);
    }];
    yield 'no user' => [static function (PasskeyDevice $device, string $options): string {
      $device->userHandle = null;

      return $device->get($options);
    }];
    yield 'an unknown passkey' => [static function (PasskeyDevice $device, string $options): string {
      $device->id = 'other';

      return $device->get($options);
    }];
    yield 'too long' => [static fn (PasskeyDevice $device, string $options): string => str_pad($device->get($options), 65537)];
    yield 'garbage' => [static fn (): string => '{"response":{"userHandle":["x"]}}'];
    yield 'not JSON' => [static fn (): string => 'passkey'];
    yield 'an array' => [static fn (): array => ['x' => 'y']];
    yield 'nothing' => [static fn (): null => null];
  }

  /**
   * testARefusedPasskeySaysNothing
   *
   * @param \Closure(PasskeyDevice, string): mixed $respond
   *
   * @return void
   */
  #[DataProvider('invalidResponses')]
  public function testARefusedPasskeySaysNothing(\Closure $respond): void
  {
    $device = $this->addPasskey(self::BOB);
    $signed = $device->id;
    $browser = $this->browser();
    $values = $this->options($browser);
    $browser->request('POST', '/login/passkey', ['_passkey' => $respond($device, $values['options']), '_csrf_token' => $values['csrf']]);

    self::assertSame(self::INVALID_PASSKEY, $this->loginError($browser));
    self::assertNull($this->account($browser));
    $log = $this->warnings();
    self::assertStringContainsString('warning: Login with a passkey refused: ', $log, 'The reason is in the log only.');
    self::assertStringNotContainsString(json_decode($values['options'], true)['challenge'], $log);
    self::assertStringNotContainsString(PasskeyDevice::encode($signed), $log);
  }

  /**
   * testAResponseIsUsedOnce
   *
   * @return void
   */
  public function testAResponseIsUsedOnce(): void
  {
    $device = $this->addPasskey(self::BOB);
    $browser = $this->browser();
    $values = $this->options($browser);
    $fields = ['_passkey' => $device->get($values['options']), '_csrf_token' => $values['csrf']];
    $browser->request('POST', '/login/passkey', $fields);
    self::assertNotNull($this->account($browser));

    $other = $this->browser();
    $browser->request('POST', '/login/passkey', ['_csrf_token' => $this->options($browser)['csrf']] + $fields);
    self::assertSame(self::INVALID_PASSKEY, $this->loginError($browser), 'In the same session.');
    $other->request('POST', '/login/passkey', ['_csrf_token' => $this->options($other)['csrf']] + $fields);
    self::assertSame(self::INVALID_PASSKEY, $this->loginError($other), 'In another one.');
  }

  /**
   * testTheChallengeOfARegistrationDoesNotLogIn
   *
   * @return void
   */
  public function testTheChallengeOfARegistrationDoesNotLogIn(): void
  {
    $device = $this->addPasskey(self::BOB);
    $browser = $this->browser();
    self::assertNull($this->loginWithPassword($browser, self::BOB));
    $browser->request('GET', '/account/passkey');
    $options = json_decode($this->json($browser)['options'], true);
    $response = $device->get((string) json_encode(['challenge' => $options['challenge'], 'rpId' => $options['rp']['id']]));

    $browser->request('POST', '/login/passkey', ['_passkey' => $response, '_csrf_token' => $this->options($browser)['csrf']]);
    self::assertSame(self::INVALID_PASSKEY, $this->loginError($browser));
  }

  /**
   * testADisabledAccountIsRefused
   *
   * @return void
   */
  public function testADisabledAccountIsRefused(): void
  {
    $device = $this->addPasskey(self::BOB);
    $this->findUser(self::BOB)->setIsActive(false);
    $this->doctrine()->flush();

    $browser = $this->browser();
    self::assertNotNull($this->loginWithPasskey($browser, $device));
    self::assertNull($this->account($browser));
  }

  /**
   * testTheAttemptsOfAnAccountAreLimited
   *
   * @return void
   */
  public function testTheAttemptsOfAnAccountAreLimited(): void
  {
    $jane = $this->addPasskey(self::JANE);
    $bob = $this->addPasskey(self::BOB);
    $wrong = clone $bob;
    $wrong->userVerified = false;
    for ($i = 0; $i < PasskeyKernel::MAX_ATTEMPTS; ++$i)
    {
      $this->loginWithPasskey($this->browser(), $wrong);
    }

    $browser = $this->browser();
    self::assertStringContainsString('Too many failed login attempts', (string) $this->loginWithPasskey($browser, $bob), 'Even with the right passkey.');
    self::assertNull($this->account($browser));
    self::assertNull($this->loginWithPasskey($this->browser(), $jane), 'Another account.');
    $this->clearThrottling();
    self::assertNull($this->loginWithPasskey($this->browser(), $bob));
  }

  /**
   * testAPasskeyRemembersTheUser
   *
   * @return void
   */
  public function testAPasskeyRemembersTheUser(): void
  {
    $device = $this->addPasskey(self::JANE);
    $browser = $this->browser();
    self::assertNull($this->loginWithPasskey($browser, $device));
    self::assertNull($browser->getCookieJar()->get('REMEMBERME'), 'Not asked.');

    $browser = $this->browser();
    self::assertNull($this->loginWithPasskey($browser, $device, true));
    $cookie = $browser->getCookieJar()->get('REMEMBERME');
    self::assertNotNull($cookie);
    self::assertSame(['user' => self::JANE, 'token' => 'RememberMeToken', 'passkey' => false], $this->account($this->browser($cookie)), 'Even when the passkey is required.');
  }

  /**
   * testTheLoginOfTheCodeIsNotTheOneOfAPasskey
   * Security::login() with the authenticator "passkey": nobody gave a passkey.
   *
   * @return void
   */
  public function testTheLoginOfTheCodeIsNotTheOneOfAPasskey(): void
  {
    $device = $this->addPasskey(self::BOB);
    $this->enableTwoFactor(self::BOB);
    $browser = $this->browser();
    $this->loginWithPasskey($browser, $device);

    $browser->request('GET', '/account/login');
    self::assertFalse($this->json($browser)['passkey']);
    self::assertNull($this->account($browser), 'The code is asked.');
  }

  /**
   * testAComputerLogsInWithAPhone
   * The same login as with a passkey: no code, even when the two-factor authentication is enabled or required.
   *
   * @return void
   */
  public function testAComputerLogsInWithAPhone(): void
  {
    foreach ([self::JANE, self::BOB] as $email)
    {
      $device = $this->addPasskey($email);
      $computer = $this->browser();
      self::assertNull($this->loginWithPhone($computer, $device));
      self::assertSame(['user' => $email, 'token' => 'PostAuthenticationToken', 'passkey' => true], $this->account($computer));

      $this->enableTwoFactor($email);
      $computer = $this->browser();
      self::assertNull($this->loginWithPhone($computer, $device));
      self::assertSame($email, $this->account($computer)['user'] ?? null, 'No code.');
    }
    self::assertSame('', $this->warnings());
  }

  /**
   * testTheComputerWaitsForThePhone
   *
   * @return void
   */
  public function testTheComputerWaitsForThePhone(): void
  {
    $device = $this->addPasskey(self::BOB);
    $computer = $this->browser();
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $this->startPhoneLogin($this->browser())['csrf']]);
    self::assertSame(self::INVALID_PHONE_LOGIN, $this->loginError($computer), 'No login in the session.');

    $login = $this->startPhoneLogin($computer);
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertSame(self::INVALID_PHONE_LOGIN, $this->loginError($computer));
    self::assertNull($this->account($computer));
    self::assertStringContainsString('warning: Login of the computer with the phone refused: ', $this->warnings(), 'The reason is in the log only.');
    self::assertStringNotContainsString($login['id'], $this->warnings());

    $this->approvePhoneLogin($login, $device);
    foreach (['GET', 'PUT'] as $method)
    {
      $computer->request($method, '/login/phone/check', ['_csrf_token' => $login['csrf']]);
      self::assertSame(404, $computer->getResponse()->getStatusCode(), $method);
    }
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertNull($this->loginError($computer));
    self::assertSame(self::BOB, $this->account($computer)['user'] ?? null);
  }

  /**
   * testTheLoginOfAPhoneNeedsItsCsrfToken
   *
   * @return void
   */
  public function testTheLoginOfAPhoneNeedsItsCsrfToken(): void
  {
    $device = $this->addPasskey(self::BOB);
    $computer = $this->browser();
    $login = $this->startPhoneLogin($computer);
    $this->approvePhoneLogin($login, $device);
    foreach (['wrong', '', null, ['x'], $this->options($computer)['csrf']] as $token)
    {
      $computer->request('POST', '/login/phone/check', ['_csrf_token' => $token]);
      self::assertSame('Invalid CSRF token.', $this->loginError($computer));
      self::assertNull($this->account($computer));
      $this->clearThrottling();
    }

    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertNull($this->loginError($computer), 'A post of another site does not use the login.');
    self::assertNotNull($this->account($computer));
  }

  /**
   * testTheLoginOfAPhoneIsTheOneOfItsSessionAndWorksOnce
   *
   * @return void
   */
  public function testTheLoginOfAPhoneIsTheOneOfItsSessionAndWorksOnce(): void
  {
    $device = $this->addPasskey(self::BOB);
    $computer = $this->browser();
    $login = $this->startPhoneLogin($computer);
    $this->approvePhoneLogin($login, $device);

    $other = $this->browser();
    $otherLogin = $this->startPhoneLogin($other);
    $other->request('POST', '/login/phone/check', ['_csrf_token' => $otherLogin['csrf'], 'id' => $login['id']]);
    self::assertSame(self::INVALID_PHONE_LOGIN, $this->loginError($other), 'Whoever knows the QR code is not logged in.');
    self::assertNull($this->account($other));

    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertNull($this->loginError($computer));
    self::assertNotNull($this->account($computer));
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertSame(self::INVALID_PHONE_LOGIN, $this->loginError($computer), 'The same post again.');
  }

  /**
   * testAUserWhoCannotLogInIsRefusedWithAPhone
   *
   * @return void
   */
  public function testAUserWhoCannotLogInIsRefusedWithAPhone(): void
  {
    $device = $this->addPasskey(self::BOB);
    $computer = $this->browser();
    $login = $this->startPhoneLogin($computer);
    $this->approvePhoneLogin($login, $device);
    $this->findUser(self::BOB)->setIsActive(false);
    $this->doctrine()->flush();
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertNotNull($this->loginError($computer), 'Disabled after the answer of the phone.');
    self::assertNull($this->account($computer));

    self::assertNotNull($this->loginWithPhone($computer, $device), 'Disabled before.');
    self::assertNull($this->account($computer));

    $this->clearThrottling();
    $login = $this->startPhoneLogin($computer);
    $this->approvePhoneLogin($login, $device);
    $id = $this->findUser(self::BOB)->getId();
    $this->passkeys()->removeAll($this->findUser(self::BOB));
    $this->doctrine()->getConnection()->executeStatement('DELETE FROM austral_security_user WHERE id = ?', [$id]);
    $this->doctrine()->clear();
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertSame(self::INVALID_PHONE_LOGIN, $this->loginError($computer), 'Removed.');
  }

  /**
   * testTheAttemptsOfAPhoneAreLimited
   *
   * @return void
   */
  public function testTheAttemptsOfAPhoneAreLimited(): void
  {
    $device = $this->addPasskey(self::BOB);
    $computer = $this->browser();
    $login = $this->startPhoneLogin($computer);
    $this->approvePhoneLogin($login, $device);
    for ($i = 0; $i < PasskeyKernel::MAX_ATTEMPTS; ++$i)
    {
      $computer->request('POST', '/login/phone/check', ['_csrf_token' => 'wrong']);
    }
    $computer->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']]);
    self::assertStringContainsString('Too many failed login attempts', (string) $this->loginError($computer));
    self::assertNull($this->account($computer));
  }

  /**
   * testAPhoneRemembersTheUserOfTheComputer
   *
   * @return void
   */
  public function testAPhoneRemembersTheUserOfTheComputer(): void
  {
    $device = $this->addPasskey(self::JANE);
    $computer = $this->browser();
    self::assertNull($this->loginWithPhone($computer, $device));
    self::assertNull($computer->getCookieJar()->get('REMEMBERME'), 'Not asked.');

    $computer = $this->browser();
    self::assertNull($this->loginWithPhone($computer, $device, true));
    $cookie = $computer->getCookieJar()->get('REMEMBERME');
    self::assertNotNull($cookie);
    self::assertSame(['user' => self::JANE, 'token' => 'RememberMeToken', 'passkey' => false], $this->account($this->browser($cookie)));
    $this->passkeys()->removeAll($this->findUser(self::JANE));
    self::assertNull($this->account($this->browser($cookie)), 'The cookie stops with the passkey.');
  }

  /**
   * testTheLoginOfTheCodeIsNotTheOneOfAPhone
   * Security::login() with the authenticator "passkey_phone": nobody gave a passkey.
   *
   * @return void
   */
  public function testTheLoginOfTheCodeIsNotTheOneOfAPhone(): void
  {
    $device = $this->addPasskey(self::BOB);
    $this->enableTwoFactor(self::BOB);
    $computer = $this->browser();
    self::assertNull($this->loginWithPhone($computer, $device));

    $computer->request('GET', '/account/login?authenticator=passkey_phone');
    self::assertFalse($this->json($computer)['passkey']);
    self::assertNull($this->account($computer), 'The code is asked.');
  }

  /**
   * testAFirewallWithThePhoneOnly
   *
   * @return void
   */
  public function testAFirewallWithThePhoneOnly(): void
  {
    // The default paths of "passkey_phone"
    $this->start(['firewalls' => ['main' => ['passkey' => false, 'passkey_phone' => ['default_target_path' => '/account']]]]);
    $device = $this->addPasskey(self::JANE);
    $computer = $this->browser();
    self::assertNull($this->loginWithPhone($computer, $device));
    self::assertSame(self::JANE, $this->account($computer)['user'] ?? null);
    self::assertSame(self::PASSKEY_REQUIRED, $this->loginWithPassword($this->browser(), self::JANE), 'The password does not go around it.');
  }

  /**
   * testAnotherLoginIsRefusedWhenThePasskeyIsRequired
   * An obligation, a passkey and no two-factor method: someone who knows the password would enable his own method.
   *
   * @return void
   */
  public function testAnotherLoginIsRefusedWhenThePasskeyIsRequired(): void
  {
    $this->addPasskey(self::JANE);

    $browser = $this->browser();
    self::assertSame(self::PASSKEY_REQUIRED, $this->loginWithPassword($browser, self::JANE, remember: true));
    self::assertNull($this->account($browser));
    self::assertNull($browser->getCookieJar()->get('REMEMBERME'));

    $browser = $this->browser();
    self::assertSame(self::PASSKEY_REQUIRED, $this->loginWithLink($browser, self::JANE));
    self::assertNull($this->account($browser));

    self::assertSame('Invalid credentials.', $this->loginWithPassword($this->browser(), self::JANE, 'wrong'), 'Nothing without the password.');
  }

  /**
   * testTheOtherLoginsAreNotRefused
   *
   * @return void
   */
  public function testTheOtherLoginsAreNotRefused(): void
  {
    // The obligation, without passkey: the page of the admin asks him to enable a method
    $browser = $this->browser();
    self::assertNull($this->loginWithPassword($browser, self::JANE));
    self::assertSame(self::JANE, $this->account($browser)['user'] ?? null);
    $browser = $this->browser();
    self::assertNull($this->loginWithLink($browser, self::JANE));
    self::assertSame(self::JANE, $this->account($browser)['user'] ?? null);

    // A passkey, without obligation
    $this->addPasskey(self::BOB);
    $browser = $this->browser();
    self::assertNull($this->loginWithPassword($browser, self::BOB));
    self::assertSame(self::BOB, $this->account($browser)['user'] ?? null);
    $browser = $this->browser();
    self::assertNull($this->loginWithLink($browser, self::BOB));
    self::assertSame(self::BOB, $this->account($browser)['user'] ?? null);
  }

  /**
   * testSwitchUserAndAFirewallWithoutSessionAreNotRefused
   *
   * @return void
   */
  public function testSwitchUserAndAFirewallWithoutSessionAreNotRefused(): void
  {
    $this->addPasskey(self::JANE);

    $root = $this->browser();
    self::assertNull($this->loginWithPassword($root, 'root@austral.test'));
    $root->request('GET', '/account?_switch_user='.self::JANE);
    self::assertSame(['user' => self::JANE, 'token' => 'SwitchUserToken', 'passkey' => false], $this->account($root));

    $api = $this->browser();
    $api->request('GET', '/api/account', server: ['PHP_AUTH_USER' => self::JANE, 'PHP_AUTH_PW' => 'secret']);
    self::assertSame(self::JANE, $this->json($api)['user']);
    self::assertNull($this->account($api), 'No session.');
  }

  /**
   * testTheOlderSessionsAndCookiesAreClosed
   *
   * @return void
   */
  public function testTheOlderSessionsAndCookiesAreClosed(): void
  {
    [$session, $cookie] = $this->openWithPassword(self::JANE);
    self::assertNotNull($this->account($this->browser($cookie)));

    $current = $this->browser();
    self::assertNull($this->loginWithPassword($current, self::JANE));
    $device = new PasskeyDevice();
    $current->request('GET', '/account/passkey');
    $current->request('POST', '/account/passkey', ['response' => $device->create($this->json($current)['options'])]);
    self::assertSame(200, $current->getResponse()->getStatusCode());

    self::assertSame(self::JANE, $this->account($current)['user'] ?? null, 'The session that adds the passkey goes on.');
    self::assertNull($this->account($session));
    self::assertNull($this->account($this->browser($cookie)), 'Otherwise the cookie of a password goes around the passkey.');

    $session = $this->browser();
    self::assertNull($this->loginWithPasskey($session, $device, true));
    $cookie = $session->getCookieJar()->get('REMEMBERME');
    self::assertNotNull($cookie);
    self::assertNotNull($this->account($this->browser($cookie)));
    $passkeys = $this->passkeys();
    $passkeys->remove($passkeys->selectByUser($this->findUser(self::JANE))[0]);
    self::assertNull($this->account($session));
    self::assertNull($this->account($this->browser($cookie)));
    self::assertSame(self::INVALID_PASSKEY, $this->loginWithPasskey($this->browser(), $device));
    self::assertNull($this->loginWithPassword($this->browser(), self::JANE), 'The password again.');
  }

  /**
   * testTheCookiesOfAFirewallThatDoNotStopWithThePasskeyAreRefused
   * A firewall without "passkey" and with its own session keeps the cookies it wants.
   *
   * @return void
   */
  public function testTheCookiesOfAFirewallThatDoNotStopWithThePasskeyAreRefused(): void
  {
    $this->start(['firewalls' => ['other' => [
      'pattern' => '^/other',
      'provider' => 'austral_security_user',
      'user_checker' => 'austral.security.user_checker',
      'form_login' => ['login_path' => 'app_other_login', 'check_path' => 'app_other_login', 'default_target_path' => 'app_other'],
      'remember_me' => ['signature_properties' => ['password']],
    ]]]);
    $cookies = [];
    foreach ([self::JANE, self::BOB] as $email)
    {
      $browser = $this->browser();
      $browser->request('POST', '/other/login', ['_username' => $email, '_password' => 'secret', '_remember_me' => 'on']);
      $cookies[$email] = $browser->getCookieJar()->get('REMEMBERME');
      self::assertNotNull($cookies[$email]);
      self::assertSame($email, $this->otherAccount($cookies[$email]));
      $this->addPasskey($email);
    }

    self::assertNull($this->otherAccount($cookies[self::JANE]), 'She must log in with her passkey.');
    self::assertSame(self::BOB, $this->otherAccount($cookies[self::BOB]), 'No obligation.');
  }

  /**
   * testTheCookiesInTheDatabaseAreClosed
   *
   * @return void
   */
  public function testTheCookiesInTheDatabaseAreClosed(): void
  {
    $this->start(['firewalls' => ['main' => ['remember_me' => [
      'token_provider' => 'test.token_provider',
      'signature_properties' => ['password', 'isActive', 'trustedTokenVersion'],
    ]]]]);
    [, $cookie] = $this->openWithPassword(self::BOB);
    $device = $this->addPasskey(self::BOB);
    self::assertNull($this->account($this->browser($cookie)));

    $browser = $this->browser();
    $this->loginWithPasskey($browser, $device, true);
    $cookie = $browser->getCookieJar()->get('REMEMBERME');
    self::assertNotNull($cookie);
    self::assertSame('RememberMeToken', $this->account($this->browser($cookie))['token'] ?? null);
  }

  /**
   * testAnApplicationWithoutTheTwoFactorAuthentication
   *
   * @return void
   */
  public function testAnApplicationWithoutTheTwoFactorAuthentication(): void
  {
    $this->start(['two_factor' => false]);
    [$session, $cookie] = $this->openWithPassword(self::JANE);
    $device = $this->addPasskey(self::JANE);

    self::assertNull($this->account($session));
    self::assertNull($this->account($this->browser($cookie)));
    $browser = $this->browser();
    self::assertNull($this->loginWithPasskey($browser, $device));
    self::assertTrue($this->account($browser)['passkey'] ?? null);
    self::assertNull($this->loginWithPassword($this->browser(), self::JANE), 'No obligation.');
  }

  /**
   * {@inheritDoc}
   */
  protected function tearDown(): void
  {
    parent::tearDown();
    // FrameworkBundle::boot() adds the exception handler of Symfony: PHPUnit fails a test that leaves one (risky)
    while (true)
    {
      $handler = set_exception_handler(static fn (\Throwable $exception) => null);
      restore_exception_handler();
      if (!\is_array($handler) || !$handler[0] instanceof ErrorHandler)
      {
        return;
      }
      restore_exception_handler();
    }
  }

  /**
   * start
   * The application on an empty database, with its users.
   *
   * @param array<string, mixed> $options
   *
   * @return void
   */
  private function start(array $options = []): void
  {
    self::bootKernel($options);
    new SchemaTool($this->doctrine())->createSchema($this->doctrine()->getMetadataFactory()->getAllMetadata());
    foreach ([self::JANE => UserInterface::USER_TYPE_ADMIN, self::BOB => UserInterface::USER_TYPE_USER, 'root@austral.test' => UserInterface::USER_TYPE_ROOT] as $email => $type)
    {
      $user = new User();
      $user->setEmail($email)->setUsername($email)->setIsActive(true)->setTypeUser($type)->setPlainPassword('secret');
      $this->users()->updateUser($user);
    }
    $this->clearThrottling();
    // The logins with a phone, limited by network
    $cache = self::getContainer()->get('cache.app');
    self::assertInstanceOf(CacheItemPoolInterface::class, $cache);
    $cache->clear();
  }

  /**
   * browser
   *
   * @param Cookie|null $cookie
   *
   * @return KernelBrowser
   */
  private function browser(?Cookie $cookie = null): KernelBrowser
  {
    $browser = new KernelBrowser(self::$kernel ?? throw new \LogicException('No kernel.'), ['HTTPS' => 'on', 'HTTP_HOST' => 'www.austral-docs.test', 'REMOTE_ADDR' => self::IP]);
    // The database is in memory
    $browser->disableReboot();
    $browser->followRedirects(false);
    if (null !== $cookie)
    {
      $browser->getCookieJar()->set($cookie);
    }

    return $browser;
  }

  /**
   * loginWithPassword
   *
   * @param KernelBrowser $browser
   * @param string        $email
   * @param string        $password
   * @param bool          $remember
   *
   * @return string|null Message of the login page, null when the login is accepted
   */
  private function loginWithPassword(KernelBrowser $browser, string $email, string $password = 'secret', bool $remember = false): ?string
  {
    $browser->request('POST', '/login', ['_username' => $email, '_password' => $password] + ($remember ? ['_remember_me' => 'on'] : []));

    return $this->loginError($browser);
  }

  /**
   * loginWithLink
   *
   * @param KernelBrowser $browser
   * @param string        $email
   *
   * @return string|null
   */
  private function loginWithLink(KernelBrowser $browser, string $email): ?string
  {
    $handler = self::getContainer()->get('test.login_link');
    self::assertInstanceOf(LoginLinkHandlerInterface::class, $handler);
    $browser->request('GET', $handler->createLoginLink($this->findUser($email), Request::create(PasskeyDevice::ORIGIN))->getUrl());

    return $this->loginError($browser);
  }

  /**
   * loginWithPasskey
   *
   * @param KernelBrowser $browser
   * @param PasskeyDevice $device
   * @param bool          $remember
   *
   * @return string|null
   */
  private function loginWithPasskey(KernelBrowser $browser, PasskeyDevice $device, bool $remember = false): ?string
  {
    $values = $this->options($browser);
    $browser->request('POST', '/login/passkey', ['_passkey' => $device->get($values['options']), '_csrf_token' => $values['csrf']] + ($remember ? ['_remember_me' => 'on'] : []));

    return $this->loginError($browser);
  }

  /**
   * loginError
   *
   * @param KernelBrowser $browser After the post of a login
   *
   * @return string|null
   */
  private function loginError(KernelBrowser $browser): ?string
  {
    $location = $this->location($browser);
    if (!str_ends_with($location, '/login'))
    {
      self::assertStringEndsWith('/account', $location);

      return null;
    }
    $browser->request('GET', '/login');
    $error = $this->json($browser)['error'];
    self::assertIsString($error);

    return $error;
  }

  /**
   * location
   *
   * @param KernelBrowser $browser
   *
   * @return string
   */
  private function location(KernelBrowser $browser): string
  {
    self::assertSame(302, $browser->getResponse()->getStatusCode());

    return (string) $browser->getResponse()->headers->get('Location');
  }

  /**
   * account
   *
   * @param KernelBrowser $browser
   *
   * @return array<string, mixed>|null Null when the browser is sent to the login or to the two-factor code
   */
  private function account(KernelBrowser $browser): ?array
  {
    $browser->request('GET', '/account');
    if (200 === $browser->getResponse()->getStatusCode())
    {
      return $this->json($browser);
    }
    self::assertMatchesRegularExpression('#/(login|two-factor)$#', $this->location($browser));

    return null;
  }

  /**
   * otherAccount
   *
   * @param Cookie $cookie "Remember me" cookie of the firewall "other"
   *
   * @return string|null Email of the user, null when the cookie is refused
   */
  private function otherAccount(Cookie $cookie): ?string
  {
    $browser = $this->browser($cookie);
    $browser->request('GET', '/other/account');
    if (200 !== $browser->getResponse()->getStatusCode())
    {
      self::assertStringEndsWith('/other/login', $this->location($browser));

      return null;
    }

    return $this->json($browser)['user'];
  }

  /**
   * options
   *
   * @param KernelBrowser $browser
   *
   * @return array{options: string, csrf: string}
   */
  private function options(KernelBrowser $browser): array
  {
    $browser->request('GET', '/login/options');
    $values = $this->json($browser);
    self::assertIsString($values['options'] ?? null);
    self::assertIsString($values['csrf'] ?? null);

    return ['options' => $values['options'], 'csrf' => $values['csrf']];
  }

  /**
   * json
   *
   * @param KernelBrowser $browser
   *
   * @return array<string, mixed>
   */
  private function json(KernelBrowser $browser): array
  {
    self::assertSame(200, $browser->getResponse()->getStatusCode());

    return json_decode((string) $browser->getResponse()->getContent(), true, flags: \JSON_THROW_ON_ERROR);
  }

  /**
   * openWithPassword
   *
   * @param string $email
   *
   * @return array{KernelBrowser, Cookie} A session and its "remember me" cookie
   */
  private function openWithPassword(string $email): array
  {
    $browser = $this->browser();
    self::assertNull($this->loginWithPassword($browser, $email, remember: true));
    $cookie = $browser->getCookieJar()->get('REMEMBERME');
    self::assertNotNull($cookie);
    // The session alone, without the cookie that would open another one
    $browser->getCookieJar()->expire('REMEMBERME');
    self::assertNotNull($this->account($browser));

    return [$browser, $cookie];
  }

  /**
   * addPasskey
   *
   * @param string $email
   *
   * @return PasskeyDevice
   */
  private function addPasskey(string $email): PasskeyDevice
  {
    $device = new PasskeyDevice();
    $request = Request::create(PasskeyDevice::ORIGIN);
    $request->setSession(new Session(new MockArraySessionStorage()));
    $user = $this->findUser($email);
    $this->passkeys()->register($user, $request, $device->create($this->passkeys()->startRegistration($user, $request)), 'Phone');

    return $device;
  }

  /**
   * enableTwoFactor
   *
   * @param string $email
   *
   * @return non-empty-string Secret of the application
   */
  private function enableTwoFactor(string $email): string
  {
    $twoFactor = self::getContainer()->get('austral.security.two_factor');
    self::assertInstanceOf(TwoFactorManager::class, $twoFactor);
    $user = $this->findUser($email);
    $secret = $twoFactor->startTotp($user)->secret;
    self::assertNotSame('', $secret);
    $twoFactor->confirm($user, TwoFactorManager::METHOD_TOTP, TOTP::createFromSecret($secret)->now());

    return $secret;
  }

  /**
   * findUser
   *
   * @param string $email
   *
   * @return User
   */
  private function findUser(string $email): User
  {
    $this->doctrine()->clear();
    $user = $this->users()->retrieveByEmail($email);
    self::assertInstanceOf(User::class, $user);

    return $user;
  }

  /**
   * clearThrottling
   *
   * @return void
   */
  private function clearThrottling(): void
  {
    $cache = self::getContainer()->get('test.rate_limiter');
    self::assertInstanceOf(CacheItemPoolInterface::class, $cache);
    $cache->clear();
  }

  /**
   * startPhoneLogin
   *
   * @param KernelBrowser $browser The computer
   *
   * @return array{id: string, number: int, csrf: string}
   */
  private function startPhoneLogin(KernelBrowser $browser): array
  {
    $browser->request('GET', '/login/phone');
    $values = $this->json($browser);
    self::assertIsString($values['id'] ?? null);
    self::assertIsInt($values['number'] ?? null);
    self::assertIsString($values['csrf'] ?? null);

    return ['id' => $values['id'], 'number' => $values['number'], 'csrf' => $values['csrf']];
  }

  /**
   * approvePhoneLogin
   * The answer of the phone, on the network of the computer.
   *
   * @param array{id: string, number: int, csrf: string} $login
   * @param PasskeyDevice                                $device
   *
   * @return void
   */
  private function approvePhoneLogin(array $login, PasskeyDevice $device): void
  {
    $request = Request::create(PasskeyDevice::ORIGIN, server: ['REMOTE_ADDR' => self::IP]);
    $request->setSession(new Session(new MockArraySessionStorage()));
    $phoneLogins = self::getContainer()->get('austral.security.phone_login');
    self::assertInstanceOf(PhoneLoginManager::class, $phoneLogins);
    $phoneLogins->approve($request, $login['id'], $login['number'], $device->get($this->passkeys()->startLogin($request)));
  }

  /**
   * loginWithPhone
   *
   * @param KernelBrowser $browser  The computer
   * @param PasskeyDevice $device
   * @param bool          $remember
   *
   * @return string|null
   */
  private function loginWithPhone(KernelBrowser $browser, PasskeyDevice $device, bool $remember = false): ?string
  {
    $login = $this->startPhoneLogin($browser);
    $this->approvePhoneLogin($login, $device);
    $browser->request('POST', '/login/phone/check', ['_csrf_token' => $login['csrf']] + ($remember ? ['_remember_me' => 'on'] : []));

    return $this->loginError($browser);
  }

  /**
   * passkeys
   *
   * @return PasskeyManager
   */
  private function passkeys(): PasskeyManager
  {
    $passkeys = self::getContainer()->get('austral.security.passkey');
    self::assertInstanceOf(PasskeyManager::class, $passkeys);

    return $passkeys;
  }

  /**
   * users
   *
   * @return UserEntityManager
   */
  private function users(): UserEntityManager
  {
    $users = self::getContainer()->get('austral.entity_manager.user');
    self::assertInstanceOf(UserEntityManager::class, $users);

    return $users;
  }

  /**
   * doctrine
   *
   * @return EntityManagerInterface
   */
  private function doctrine(): EntityManagerInterface
  {
    $doctrine = self::getContainer()->get('doctrine.orm.entity_manager');
    self::assertInstanceOf(EntityManagerInterface::class, $doctrine);

    return $doctrine;
  }

  /**
   * warnings
   *
   * @return string Messages logged, without those of the debug
   */
  private function warnings(): string
  {
    $logger = self::getContainer()->get('logger');
    self::assertInstanceOf(LoggerCollector::class, $logger);

    return implode("\n", preg_grep('/^(debug|info):/', $logger->messages, \PREG_GREP_INVERT) ?: []);
  }
}
