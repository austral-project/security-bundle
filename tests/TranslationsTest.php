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

namespace Austral\SecurityBundle\Tests;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

/**
 * The messages of the constraints (domain validators): the same keys in English and in French, the keys used by the
 * code present. The two passwords that differ
 * (field.error.plainPassword.repeat) are a message of form-bundle.
 * The messages of the login page (domain security): the texts of the exceptions, as those of Symfony.
 */
#[CoversNothing]
final class TranslationsTest extends TestCase
{
  private const string TRANSLATIONS = __DIR__.'/../translations';

  /**
   * The same keys in the files of every language.
   *
   * @return void
   */
  public function testTheSameKeysInEveryLanguage(): void
  {
    self::assertSame(array_keys($this->messages('en')), array_keys($this->messages('fr')));
  }

  /**
   * The keys given to the constraints, the violations and the form errors of src/.
   *
   * @return iterable<string, array{string}>
   */
  public static function usedKeys(): iterable
  {
    foreach ([
      'errors.plainPassword.regex',
      'errors.plainPassword.blank',
      'errors.currentPassword.invalid',
      'errors.role.format',
      'errors.login.used',
    ] as $key)
    {
      yield $key => [$key];
    }
  }

  /**
   * A key used by the code has a text in every language.
   *
   * @param string $key
   *
   * @return void
   */
  #[DataProvider('usedKeys')]
  public function testTheKeysUsedByTheCode(string $key): void
  {
    foreach (['en', 'fr'] as $language)
    {
      self::assertNotSame('', trim($this->messages($language)[$key] ?? ''), "{$key} in validators.{$language}");
    }
  }

  /**
   * testTheMessagesOfTheLoginPage
   *
   * @return void
   */
  public function testTheMessagesOfTheLoginPage(): void
  {
    $keys = ['Invalid passkey.', 'Log in with your passkey.', 'The login with the passkey of your phone was not accepted.'];
    $english = Yaml::parseFile(self::TRANSLATIONS.'/security.en.yaml');
    $french = Yaml::parseFile(self::TRANSLATIONS.'/security.fr.yaml');

    self::assertSame(array_combine($keys, $keys), $english);
    self::assertIsArray($french);
    self::assertSame($keys, array_keys($french));
    foreach ($french as $key => $text)
    {
      self::assertIsString($text);
      self::assertNotSame($key, $text);
      self::assertStringContainsStringIgnoringCase('passkey', $text, 'The same word in French.');
    }
  }

  /**
   * The messages of a language by key, sorted by key.
   *
   * @param string $language
   *
   * @return array<string, string>
   */
  private function messages(string $language): array
  {
    $file = self::TRANSLATIONS."/validators.{$language}.yaml";
    self::assertFileExists($file);
    $values = Yaml::parseFile($file);
    self::assertIsArray($values);
    $messages = $this->flatten($values);
    ksort($messages);

    return $messages;
  }

  /**
   * The keys in a tree, never flat keys.
   *
   * @param array<mixed> $values
   * @param string       $prefix
   *
   * @return array<string, string>
   */
  private function flatten(array $values, string $prefix = ''): array
  {
    $messages = [];
    foreach ($values as $key => $value)
    {
      self::assertStringNotContainsString('.', (string) $key, "A flat key: {$prefix}{$key}.");
      if (\is_array($value))
      {
        $messages = [...$messages, ...$this->flatten($value, "{$prefix}{$key}.")];
      }
      else
      {
        self::assertIsString($value, "{$prefix}{$key}");
        $messages["{$prefix}{$key}"] = $value;
      }
    }

    return $messages;
  }
}
