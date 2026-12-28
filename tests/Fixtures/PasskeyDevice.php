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

use CBOR\ByteStringObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;

/**
 * A browser and its device, in PHP: gives the responses of navigator.credentials.create() and get() to the options of the
 * server, with one passkey (ES256). The public properties make the responses the server must refuse. "clone" copies the
 * passkey, key included.
 */
final class PasskeyDevice
{
  public const string ORIGIN = 'https://www.austral-docs.test';

  private const int ES256 = -7;
  private const int USER_PRESENT = 0x01;
  private const int USER_VERIFIED = 0x04;
  private const int CREDENTIAL_DATA = 0x40;

  /**
   * @var string
   */
  public string $id;

  /**
   * Id of the user given at the registration, null for a device that does not give it at the login.
   *
   * @var string|null
   */
  public ?string $userHandle = null;

  /**
   * Counter of the uses, 0 for a synced passkey.
   *
   * @var int
   */
  public int $counter = 0;

  /**
   * False when the user did not unlock the device (no fingerprint, no code).
   *
   * @var bool
   */
  public bool $userVerified = true;

  /**
   * True when the page is in the frame of another site.
   *
   * @var bool
   */
  public bool $crossOrigin = false;

  /**
   * Domain signed by the device, null for the one of the options.
   *
   * @var string|null
   */
  public ?string $relyingPartyId = null;

  /**
   * True when the device signs its registration with the passkey itself (attestation "packed").
   *
   * @var bool
   */
  public bool $attested = false;

  /**
   * @var \OpenSSLAsymmetricKey
   */
  private \OpenSSLAsymmetricKey $key;

  /**
   * PasskeyDevice constructor
   *
   * @param string $origin Origin of the page
   */
  public function __construct(public string $origin = self::ORIGIN)
  {
    $this->id = random_bytes(32);
    $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $this->key = false !== $key ? $key : throw new \RuntimeException('No key.');
  }

  /**
   * create
   *
   * @param string $options Options of PasskeyManager::startRegistration()
   *
   * @return string
   */
  public function create(string $options): string
  {
    $options = json_decode($options, true, flags: \JSON_THROW_ON_ERROR);
    $this->userHandle = self::decode($options['user']['id']);
    $clientData = $this->clientData('webauthn.create', $options['challenge']);
    $credential = str_repeat("\0", 16).pack('n', \strlen($this->id)).$this->id.$this->publicKey();
    $data = $this->authenticatorData($options['rp']['id'], self::CREDENTIAL_DATA).$credential;
    $statement = MapObject::create();
    if ($this->attested)
    {
      $statement->add(TextStringObject::create('alg'), NegativeIntegerObject::create(self::ES256));
      $statement->add(TextStringObject::create('sig'), ByteStringObject::create($this->sign($data, $clientData)));
    }
    $attestation = MapObject::create()
      ->add(TextStringObject::create('fmt'), TextStringObject::create($this->attested ? 'packed' : 'none'))
      ->add(TextStringObject::create('attStmt'), $statement)
      ->add(TextStringObject::create('authData'), ByteStringObject::create($data));

    return $this->response(['clientDataJSON' => self::encode($clientData), 'attestationObject' => self::encode((string) $attestation), 'transports' => ['internal']]);
  }

  /**
   * get
   *
   * @param string $options Options of PasskeyManager::startLogin()
   *
   * @return string
   */
  public function get(string $options): string
  {
    $options = json_decode($options, true, flags: \JSON_THROW_ON_ERROR);
    $clientData = $this->clientData('webauthn.get', $options['challenge']);
    $data = $this->authenticatorData($options['rpId']);

    return $this->response([
      'clientDataJSON' => self::encode($clientData),
      'authenticatorData' => self::encode($data),
      'signature' => self::encode($this->sign($data, $clientData)),
      'userHandle' => null !== $this->userHandle ? self::encode($this->userHandle) : null,
    ]);
  }

  /**
   * encode
   *
   * @param string $value
   *
   * @return string Base64url
   */
  public static function encode(string $value): string
  {
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
  }

  /**
   * decode
   *
   * @param string $value Base64url
   *
   * @return string
   */
  public static function decode(string $value): string
  {
    return (string) base64_decode(strtr($value, '-_', '+/'), true);
  }

  /**
   * response
   *
   * @param array<string, mixed> $response
   *
   * @return string
   */
  private function response(array $response): string
  {
    $id = self::encode($this->id);

    return json_encode(['id' => $id, 'rawId' => $id, 'type' => 'public-key', 'clientExtensionResults' => new \stdClass(), 'response' => $response], \JSON_THROW_ON_ERROR);
  }

  /**
   * clientData
   *
   * @param string $type
   * @param string $challenge
   *
   * @return string
   */
  private function clientData(string $type, string $challenge): string
  {
    return json_encode(['type' => $type, 'challenge' => $challenge, 'origin' => $this->origin, 'crossOrigin' => $this->crossOrigin], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
  }

  /**
   * authenticatorData
   *
   * @param string $relyingPartyId
   * @param int    $flags
   *
   * @return string
   */
  private function authenticatorData(string $relyingPartyId, int $flags = 0): string
  {
    $flags |= self::USER_PRESENT | ($this->userVerified ? self::USER_VERIFIED : 0);

    return hash('sha256', $this->relyingPartyId ?? $relyingPartyId, true).\chr($flags).pack('N', $this->counter);
  }

  /**
   * sign
   *
   * @param string $data
   * @param string $clientData
   *
   * @return string
   */
  private function sign(string $data, string $clientData): string
  {
    openssl_sign($data.hash('sha256', $clientData, true), $signature, $this->key, \OPENSSL_ALGO_SHA256);

    return $signature;
  }

  /**
   * publicKey
   *
   * @return string COSE key
   */
  private function publicKey(): string
  {
    $details = openssl_pkey_get_details($this->key);
    $point = \is_array($details) ? $details['ec'] : throw new \RuntimeException('No public key.');

    return (string) MapObject::create()
      ->add(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2))
      ->add(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(self::ES256))
      ->add(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create(1))
      ->add(NegativeIntegerObject::create(-2), ByteStringObject::create(str_pad($point['x'], 32, "\0", \STR_PAD_LEFT)))
      ->add(NegativeIntegerObject::create(-3), ByteStringObject::create(str_pad($point['y'], 32, "\0", \STR_PAD_LEFT)));
  }
}
