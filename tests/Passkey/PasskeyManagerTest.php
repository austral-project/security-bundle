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

namespace Austral\SecurityBundle\Tests\Passkey;

use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Event\PasskeyEvent;
use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\Passkey\PasskeyCeremony;
use Austral\SecurityBundle\Passkey\PasskeyChallenges;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\Tests\Fixtures\PasskeyDevice;
use Austral\SecurityBundle\Tests\Fixtures\SecurityKit;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

/**
 * The registration and the login with a passkey, with the real signatures of PasskeyDevice.
 */
final class PasskeyManagerTest extends TestCase
{
  /**
   * @var SecurityKit
   */
  private SecurityKit $kit;

  /**
   * @var MockClock
   */
  private MockClock $clock;

  /**
   * @var PasskeyManager
   */
  private PasskeyManager $manager;

  /**
   * @var User
   */
  private User $user;

  /**
   * @var Request
   */
  private Request $request;

  /**
   * Event, user and passkey of the PasskeyEvent dispatched.
   *
   * @var list<array{string, string, string}>
   */
  private array $changes = [];

  /**
   * setUp
   *
   * @return void
   */
  protected function setUp(): void
  {
    $this->kit = new SecurityKit();
    $this->clock = new MockClock('2026-12-28 10:00:00');
    $this->manager = $this->kit->passkeyManager($this->clock);
    $this->user = $this->kit->user('jane@austral.test');
    $this->request = $this->request();
    foreach ([SecurityEvents::PASSKEY_ADDED, SecurityEvents::PASSKEY_REMOVED] as $name)
    {
      $this->kit->dispatcher->addListener($name, function (PasskeyEvent $event) use ($name): void {
        $this->changes[] = [$name, $event->getUser()->getId(), $event->getPasskey()->getName()];
      });
    }
  }

  /**
   * tearDown
   *
   * @return void
   */
  protected function tearDown(): void
  {
    Request::setTrustedHosts([]);
  }

  /**
   * testTheOptionsOfARegistration
   *
   * @return void
   */
  public function testTheOptionsOfARegistration(): void
  {
    $this->user->setFirstname('Jane')->setLastname('Doe');
    $options = json_decode($this->manager->startRegistration($this->user, $this->request), true);

    self::assertSame(['id' => 'www.austral-docs.test', 'name' => 'Austral'], $options['rp']);
    self::assertSame(['id' => PasskeyDevice::encode($this->user->getId()), 'name' => 'jane@austral.test', 'displayName' => 'Jane Doe'], $options['user'], 'The device keeps the id, not the email.');
    self::assertSame([-7, -257], array_column($options['pubKeyCredParams'], 'alg'));
    self::assertSame('required', $options['authenticatorSelection']['userVerification']);
    self::assertSame('required', $options['authenticatorSelection']['residentKey']);
    self::assertSame('none', $options['attestation'] ?? 'none');
    self::assertSame([], $options['excludeCredentials'] ?? []);
    self::assertSame(PasskeyChallenges::LIFETIME * 1000, $options['timeout']);
  }

  /**
   * testTheOptionsOfALoginTellNothing
   *
   * @return void
   */
  public function testTheOptionsOfALoginTellNothing(): void
  {
    $this->register(new PasskeyDevice());
    $options = json_decode($this->manager->startLogin($this->request), true);

    self::assertSame([], $options['allowCredentials'] ?? []);
    self::assertSame('required', $options['userVerification']);
    self::assertSame('www.austral-docs.test', $options['rpId']);
    self::assertNotSame($options['challenge'], json_decode($this->manager->startLogin($this->request), true)['challenge']);
  }

  /**
   * testARegistrationThenLogins
   *
   * @return void
   */
  public function testARegistrationThenLogins(): void
  {
    $device = new PasskeyDevice();
    $version = $this->user->getTrustedTokenVersion();
    $passkey = $this->register($device, ' My phone ');

    self::assertSame('My phone', $passkey->getName());
    self::assertSame('www.austral-docs.test', $passkey->getRelyingPartyId());
    self::assertSame(hash('sha256', $device->id), $passkey->getCredentialHash());
    self::assertEquals($this->clock->now(), $passkey->getCreatedAt());
    self::assertNotSame($version, $this->user->getTrustedTokenVersion(), 'The other sessions are closed.');
    self::assertTrue($this->manager->hasPasskey($this->user));

    $this->clock->sleep(60);
    $version = $this->user->getTrustedTokenVersion();
    foreach ([0, 0, 1, 5] as $counter)
    {
      $device->counter = $counter;
      $this->kit->clear();
      $used = $this->login($device);
      self::assertSame($this->user->getId(), $used->getUser()->getId());
      self::assertEquals($this->clock->now(), $used->getLastUsedAt());
      self::assertStringContainsString("\"counter\":{$counter}", $used->getCredential());
      self::assertSame($version, $used->getUser()->getTrustedTokenVersion(), 'A login closes nothing.');
    }
    self::assertSame([[SecurityEvents::PASSKEY_ADDED, $this->user->getId(), 'My phone']], $this->changes);
  }

  /**
   * testADeviceThatSignsItsRegistration
   *
   * @return void
   */
  public function testADeviceThatSignsItsRegistration(): void
  {
    $device = new PasskeyDevice();
    $device->attested = true;
    $passkey = $this->register($device);

    self::assertSame($passkey->getId(), $this->login($device)->getId());
  }

  /**
   * testTheNameOfAPasskey
   *
   * @return void
   */
  public function testTheNameOfAPasskey(): void
  {
    self::assertSame(255, mb_strlen($this->register(new PasskeyDevice(), str_repeat('é', 255))->getName()));
    foreach (['  ', str_repeat('é', 256)] as $name)
    {
      try
      {
        $this->register(new PasskeyDevice(), $name);
        self::fail('\InvalidArgumentException expected.');
      }
      catch (\InvalidArgumentException)
      {
        self::assertCount(1, $this->manager->selectByUser($this->user));
      }
    }
  }

  /**
   * refusedDevices
   *
   * @return iterable<string, array{array<string, mixed>}>
   */
  public static function refusedDevices(): iterable
  {
    yield 'the user is not verified' => [['userVerified' => false]];
    yield 'another site' => [['origin' => 'https://www.austral-other.test']];
    yield 'a subdomain' => [['origin' => 'https://sub.www.austral-docs.test']];
    yield 'the parent domain' => [['origin' => 'https://austral-docs.test']];
    yield 'without HTTPS' => [['origin' => 'http://www.austral-docs.test']];
    yield 'another port' => [['origin' => 'https://www.austral-docs.test:8443']];
    yield 'in the frame of another site' => [['crossOrigin' => true]];
    yield 'another domain signed' => [['relyingPartyId' => 'www.austral-other.test']];
  }

  /**
   * testARefusedRegistration
   *
   * @param array<string, mixed> $values Properties of the device
   *
   * @return void
   */
  #[DataProvider('refusedDevices')]
  public function testARefusedRegistration(array $values): void
  {
    $this->assertRefused(fn () => $this->register($this->device($values)));
    self::assertFalse($this->manager->hasPasskey($this->user));
    self::assertSame([], $this->changes);
  }

  /**
   * testARefusedLogin
   *
   * @param array<string, mixed> $values Properties of the device
   *
   * @return void
   */
  #[DataProvider('refusedDevices')]
  public function testARefusedLogin(array $values): void
  {
    $device = new PasskeyDevice();
    $passkey = $this->register($device);

    $this->assertRefused(fn () => $this->login($this->device($values, $device)));
    self::assertNull($passkey->getLastUsedAt());
    self::assertSame($passkey->getId(), $this->login($device)->getId());
  }

  /**
   * testAResponseIsUsedOnce
   *
   * @return void
   */
  public function testAResponseIsUsedOnce(): void
  {
    $device = new PasskeyDevice();
    $response = $device->create($this->manager->startRegistration($this->user, $this->request));
    $this->manager->register($this->user, $this->request, $response, 'Phone');
    $this->manager->removeAll($this->user);
    $this->assertRefused(fn () => $this->manager->register($this->user, $this->request, $response, 'Phone'), 'challenge');

    $this->register($device);
    $response = $device->get($this->manager->startLogin($this->request));
    $this->manager->verify($this->request, $response);
    $this->assertRefused(fn () => $this->manager->verify($this->request, $response), 'challenge');
  }

  /**
   * testAChallengeIsLostWithARefusedResponse
   *
   * @return void
   */
  public function testAChallengeIsLostWithARefusedResponse(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $options = $this->manager->startLogin($this->request);

    $this->assertRefused(fn () => $this->manager->verify($this->request, $this->device(['userVerified' => false], $device)->get($options)), 'refused');
    $this->assertRefused(fn () => $this->manager->verify($this->request, $device->get($options)), 'challenge');
  }

  /**
   * testAResponseOfAnotherSessionOrTooLate
   *
   * @return void
   */
  public function testAResponseOfAnotherSessionOrTooLate(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $response = $device->get($this->manager->startLogin($this->request));

    $this->assertRefused(fn () => $this->manager->verify($this->request(), $response), 'challenge');
    $this->clock->sleep(PasskeyChallenges::LIFETIME);
    $this->assertRefused(fn () => $this->manager->verify($this->request, $response), 'challenge');
  }

  /**
   * testTheChallengeOfARegistrationIsNotTheOneOfALogin
   *
   * @return void
   */
  public function testTheChallengeOfARegistrationIsNotTheOneOfALogin(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $options = json_decode($this->manager->startRegistration($this->user, $this->request), true);
    $response = $device->get((string) json_encode(['challenge' => $options['challenge'], 'rpId' => $options['rp']['id']]));
    $this->assertRefused(fn () => $this->manager->verify($this->request, $response), 'challenge');

    $options = json_decode($this->manager->startLogin($this->request), true);
    $response = new PasskeyDevice()->create((string) json_encode(['challenge' => $options['challenge'], 'rp' => ['id' => $options['rpId']], 'user' => ['id' => PasskeyDevice::encode($this->user->getId())]]));
    $this->assertRefused(fn () => $this->manager->register($this->user, $this->request, $response, 'Phone'), 'challenge');
  }

  /**
   * testARegistrationIsTheOneOfItsUser
   *
   * @return void
   */
  public function testARegistrationIsTheOneOfItsUser(): void
  {
    $john = $this->kit->user('john@austral.test');
    $response = new PasskeyDevice()->create($this->manager->startRegistration($john, $this->request));

    $this->assertRefused(fn () => $this->manager->register($this->user, $this->request, $response, 'Phone'), 'challenge');
  }

  /**
   * testTheUserOfTheResponseIsTheOneOfThePasskey
   *
   * @return void
   */
  public function testTheUserOfTheResponseIsTheOneOfThePasskey(): void
  {
    $john = $this->kit->user('john@austral.test');
    $device = new PasskeyDevice();
    $this->register($device);

    foreach ([$john->getId(), 'jane@austral.test', '', null] as $userHandle)
    {
      $this->assertRefused(fn () => $this->login($this->device(['userHandle' => $userHandle], $device)));
    }
  }

  /**
   * testAPasskeyWithAnotherKeyOrUnknown
   *
   * @return void
   */
  public function testAPasskeyWithAnotherKeyOrUnknown(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);

    $this->assertRefused(fn () => $this->login($this->device(['id' => $device->id, 'userHandle' => $this->user->getId()])), 'refused');
    $this->assertRefused(fn () => $this->login($this->device(['userHandle' => $this->user->getId()])), 'unknown');
  }

  /**
   * testACopyOfAPasskeyIsSeenWithItsCounter
   *
   * @return void
   */
  public function testACopyOfAPasskeyIsSeenWithItsCounter(): void
  {
    $device = new PasskeyDevice();
    $device->counter = 5;
    $this->register($device);
    $copy = clone $device;
    $device->counter = 7;
    $this->login($device);

    foreach ([0, 6, 7] as $counter)
    {
      $copy->counter = $counter;
      $this->kit->clear();
      $this->assertRefused(fn () => $this->login($copy), 'refused');
    }
    $device->counter = 8;
    self::assertStringContainsString('"counter":8', $this->login($device)->getCredential());
  }

  /**
   * testAPasskeyIsRegisteredOnce
   *
   * @return void
   */
  public function testAPasskeyIsRegisteredOnce(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $john = $this->kit->user('john@austral.test');
    $version = $john->getTrustedTokenVersion();
    $response = $device->create($this->manager->startRegistration($john, $this->request));

    $this->assertRefused(fn () => $this->manager->register($john, $this->request, $response, 'Phone'), 'already registered');
    self::assertTrue($this->kit->doctrine->isOpen(), 'The page goes on.');
    self::assertSame($version, $john->getTrustedTokenVersion());
    self::assertFalse($this->manager->hasPasskey($john));
  }

  /**
   * testTheSamePasskeyRegisteredAtTheSameTime
   *
   * @return void
   */
  public function testTheSamePasskeyRegisteredAtTheSameTime(): void
  {
    $device = new PasskeyDevice();
    $john = $this->kit->user('john@austral.test');
    $version = $this->user->getTrustedTokenVersion();
    // Another request saves the credential after the check of this one
    $this->kit->dispatcher->addListener('austral.entity_manager.update', function () use ($device, $john): void {
      $this->kit->doctrine->getConnection()->executeStatement('INSERT INTO austral_security_passkey (id, user_id, credential_hash, credential, relying_party_id, name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)', ['other', $john->getId(), hash('sha256', $device->id), '{}', 'www.austral-docs.test', 'Other', '2026-12-28 10:00:00']);
    });

    $this->assertRefused(fn () => $this->register($device), 'already registered');
    self::assertSame([], $this->changes);
    self::assertSame($version, (int) $this->kit->doctrine->getConnection()->fetchOne('SELECT two_factor_version FROM austral_security_user WHERE id = ?', [$this->user->getId()]));
  }

  /**
   * invalidResponses
   *
   * @return iterable<string, array{string}>
   */
  public static function invalidResponses(): iterable
  {
    yield 'empty' => [''];
    yield 'not JSON' => ['passkey'];
    yield 'a number' => ['1'];
    yield 'null' => ['null'];
    yield 'an empty object' => ['{}'];
    yield 'a list as response' => ['{"id":"YQ","rawId":"YQ","type":"public-key","response":[]}'];
    yield 'other types' => ['{"id":[],"rawId":{},"type":1,"response":{"clientDataJSON":[],"authenticatorData":1,"signature":null}}'];
    yield 'broken data' => ['{"id":"YQ","rawId":"YQ","type":"public-key","response":{"clientDataJSON":"e30","attestationObject":"_____w"}}'];
    yield 'no challenge' => ['{"id":"YQ","rawId":"YQ","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"YQ","signature":"YQ","userHandle":"YQ"}}'];
  }

  /**
   * testAnInvalidResponse
   *
   * @param string $response
   *
   * @return void
   */
  #[DataProvider('invalidResponses')]
  public function testAnInvalidResponse(string $response): void
  {
    $this->assertRefused(fn () => $this->manager->register($this->user, $this->request, $response, 'Phone'));
    $this->assertRefused(fn () => $this->manager->verify($this->request, $response));
  }

  /**
   * testATooLongResponse
   *
   * @return void
   */
  public function testATooLongResponse(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $response = $device->get($this->manager->startLogin($this->request));

    $this->assertRefused(fn () => $this->manager->verify($this->request, str_pad($response, PasskeyCeremony::RESPONSE_LENGTH + 1)), 'too long');
    $this->manager->verify($this->request, str_pad($response, PasskeyCeremony::RESPONSE_LENGTH));
  }

  /**
   * testAResponseIsNotTheOneOfTheOtherCeremony
   *
   * @return void
   */
  public function testAResponseIsNotTheOneOfTheOtherCeremony(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $options = json_decode($this->manager->startLogin($this->request), true);
    $response = $device->create((string) json_encode($options + ['rp' => ['id' => $options['rpId']], 'user' => ['id' => PasskeyDevice::encode($this->user->getId())]]));
    $this->assertRefused(fn () => $this->manager->verify($this->request, $response), 'not the one of a login');

    $options = json_decode($this->manager->startRegistration($this->user, $this->request), true);
    $response = $device->get((string) json_encode($options + ['rpId' => $options['rp']['id']]));
    $this->assertRefused(fn () => $this->manager->register($this->user, $this->request, $response, 'Phone'), 'not the one of a registration');
  }

  /**
   * testThePasskeysOfTheDomainAreExcluded
   *
   * @return void
   */
  public function testThePasskeysOfTheDomainAreExcluded(): void
  {
    $device = new PasskeyDevice();
    $this->register($device);
    $this->register(new PasskeyDevice('https://www.austral-other.test'), 'Other', $this->request('https://www.austral-other.test/'));

    $options = json_decode($this->manager->startRegistration($this->user, $this->request), true);
    self::assertSame([PasskeyDevice::encode($device->id)], array_column($options['excludeCredentials'], 'id'));
  }

  /**
   * testAParentDomainSharesThePasskeys
   *
   * @return void
   */
  public function testAParentDomainSharesThePasskeys(): void
  {
    Request::setTrustedHosts(['^(www|admin)\\.austral-docs\\.test$']);
    $this->manager = $this->kit->passkeyManager($this->clock, 'austral-docs.test');
    $device = new PasskeyDevice();
    $passkey = $this->register($device);
    self::assertSame('austral-docs.test', $passkey->getRelyingPartyId());

    $device->origin = 'https://admin.austral-docs.test';
    self::assertSame($passkey->getId(), $this->login($device, $this->request('https://admin.austral-docs.test/'))->getId());
    $this->assertRefused(fn () => $this->login($device), 'refused');
  }

  /**
   * testAParentDomainNeedsTheHostsOfTheApplication
   * Otherwise the page of another subdomain can ask for a passkey, and its response be sent with its own host.
   *
   * @return void
   */
  public function testAParentDomainNeedsTheHostsOfTheApplication(): void
  {
    $manager = $this->kit->passkeyManager($this->clock, 'austral-docs.test');
    foreach ([fn (): string => $manager->startLogin($this->request), fn (): string => $manager->startRegistration($this->user, $this->request)] as $start)
    {
      try
      {
        $start();
        self::fail('\LogicException expected.');
      }
      catch (\LogicException $exception)
      {
        self::assertStringContainsString('framework.trusted_hosts', $exception->getMessage());
      }
    }
  }

  /**
   * testAChallengeIsTheOneOfItsHost
   * A challenge of the application, signed on the page of another subdomain and sent with the host of this page.
   *
   * @return void
   */
  public function testAChallengeIsTheOneOfItsHost(): void
  {
    Request::setTrustedHosts(['austral-docs\\.test$']);
    $this->manager = $this->kit->passkeyManager($this->clock, 'austral-docs.test');
    $device = new PasskeyDevice();
    $this->register($device);
    $device->origin = 'https://blog.austral-docs.test';
    $blog = $this->request('https://blog.austral-docs.test/');
    $blog->setSession($this->request->getSession());

    $response = $device->get($this->manager->startLogin($this->request));
    $this->assertRefused(fn () => $this->manager->verify($blog, $response), 'challenge');
    $response = new PasskeyDevice('https://blog.austral-docs.test')->create($this->manager->startRegistration($this->user, $this->request));
    $this->assertRefused(fn () => $this->manager->register($this->user, $blog, $response, 'Phone'), 'challenge');
  }

  /**
   * refusedHosts
   *
   * @return iterable<string, array{string, string|null, string}>
   */
  public static function refusedHosts(): iterable
  {
    yield 'without HTTPS' => ['http://www.austral-docs.test/', null, 'HTTPS'];
    yield 'a host that ends like localhost' => ['http://australlocalhost/', null, 'HTTPS'];
    yield 'another domain' => ['https://www.austral-other.test/', 'austral-docs.test', 'is neither'];
    yield 'a domain that ends like it' => ['https://other-austral-docs.test/', 'austral-docs.test', 'is neither'];
    yield 'its parent' => ['https://austral-docs.test/', 'www.austral-docs.test', 'is neither'];
  }

  /**
   * testARefusedHost
   *
   * @param string      $url
   * @param string|null $relyingPartyId
   * @param string      $message
   *
   * @return void
   */
  #[DataProvider('refusedHosts')]
  public function testARefusedHost(string $url, ?string $relyingPartyId, string $message): void
  {
    Request::setTrustedHosts(['.']);
    $manager = $this->kit->passkeyManager($this->clock, $relyingPartyId);
    foreach ([fn (Request $request) => $manager->startLogin($request), fn (Request $request) => $manager->startRegistration($this->user, $request)] as $start)
    {
      try
      {
        $start($this->request($url));
        self::fail('\LogicException expected.');
      }
      catch (\LogicException $exception)
      {
        self::assertStringContainsString($message, $exception->getMessage());
      }
    }
  }

  /**
   * testLocalhostWithoutHttps
   *
   * @return void
   */
  public function testLocalhostWithoutHttps(): void
  {
    foreach (['http://localhost:8000', 'http://austral.localhost'] as $origin)
    {
      $device = new PasskeyDevice($origin);
      $request = $this->request($origin.'/');
      $passkey = $this->register($device, 'Phone', $request);
      self::assertSame($passkey->getId(), $this->login($device, $request)->getId());
    }
  }

  /**
   * testAPasskeyGivenByAPageIsTheOneOfItsUser
   *
   * @return void
   */
  public function testAPasskeyGivenByAPageIsTheOneOfItsUser(): void
  {
    $passkey = $this->kit->passkey($this->user);
    $john = $this->kit->user('john@austral.test');
    $this->kit->passkey($john, 'John');

    self::assertSame($passkey, $this->manager->retrieveByUser($this->user, $passkey->getId()));
    self::assertNull($this->manager->retrieveByUser($john, $passkey->getId()));
    self::assertNull($this->manager->retrieveByUser($this->user, 'unknown'));
  }

  /**
   * testARemovedPasskey
   *
   * @return void
   */
  public function testARemovedPasskey(): void
  {
    $phone = new PasskeyDevice();
    $laptop = new PasskeyDevice();
    $passkey = $this->register($phone);
    $this->register($laptop, 'Laptop');
    $this->changes = [];
    $version = $this->user->getTrustedTokenVersion();

    $this->manager->remove($passkey);
    self::assertNotSame($version, $this->user->getTrustedTokenVersion(), 'The other sessions are closed.');
    self::assertSame(['Laptop'], array_map('strval', $this->manager->selectByUser($this->user)));
    $this->assertRefused(fn () => $this->login($phone), 'unknown');
    $this->login($laptop);
    self::assertSame([[SecurityEvents::PASSKEY_REMOVED, $this->user->getId(), 'Phone']], $this->changes);
  }

  /**
   * testAllThePasskeysAreRemoved
   *
   * @return void
   */
  public function testAllThePasskeysAreRemoved(): void
  {
    $john = $this->kit->user('john@austral.test');
    $this->kit->passkey($john, 'John');
    $this->kit->passkey($this->user, 'Phone');
    $this->kit->passkey($this->user, 'Laptop');
    $version = $this->user->getTrustedTokenVersion();

    $this->manager->removeAll($this->user);
    self::assertFalse($this->manager->hasPasskey($this->user));
    self::assertTrue($this->manager->hasPasskey($john));
    self::assertNotSame($version, $this->user->getTrustedTokenVersion());
    self::assertCount(2, $this->changes);

    $version = $this->user->getTrustedTokenVersion();
    $this->manager->removeAll($this->user);
    self::assertSame($version, $this->user->getTrustedTokenVersion(), 'Nothing to remove: the sessions stay open.');
  }

  /**
   * register
   *
   * @param PasskeyDevice $device
   * @param string        $name
   * @param Request|null  $request
   *
   * @return PasskeyInterface
   */
  private function register(PasskeyDevice $device, string $name = 'Phone', ?Request $request = null): PasskeyInterface
  {
    $request ??= $this->request;

    return $this->manager->register($this->user, $request, $device->create($this->manager->startRegistration($this->user, $request)), $name);
  }

  /**
   * login
   *
   * @param PasskeyDevice $device
   * @param Request|null  $request
   *
   * @return PasskeyInterface
   */
  private function login(PasskeyDevice $device, ?Request $request = null): PasskeyInterface
  {
    $request ??= $this->request;

    return $this->manager->verify($request, $device->get($this->manager->startLogin($request)));
  }

  /**
   * device
   *
   * @param array<string, mixed> $values
   * @param PasskeyDevice|null   $device Copied with its key
   *
   * @return PasskeyDevice
   */
  private function device(array $values, ?PasskeyDevice $device = null): PasskeyDevice
  {
    $copy = null !== $device ? clone $device : new PasskeyDevice();
    foreach ($values as $name => $value)
    {
      $copy->{$name} = $value;
    }

    return $copy;
  }

  /**
   * request
   *
   * @param string $url
   *
   * @return Request With its own session
   */
  private function request(string $url = PasskeyDevice::ORIGIN.'/'): Request
  {
    $request = Request::create($url);
    $request->setSession(new Session(new MockArraySessionStorage()));

    return $request;
  }

  /**
   * assertRefused
   *
   * @param \Closure(): mixed $action
   * @param string            $message In the message of the exception, for the log
   *
   * @return void
   */
  private function assertRefused(\Closure $action, string $message = ''): void
  {
    try
    {
      $action();
    }
    catch (InvalidPasskeyException $exception)
    {
      self::assertStringContainsString($message, $exception->getMessage());

      return;
    }
    self::fail('InvalidPasskeyException expected.');
  }
}
