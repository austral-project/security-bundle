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

namespace Austral\SecurityBundle\Tests\Bridge\Admin;

use Austral\SecurityBundle\Bridge\Admin\GroupFormListener;
use Austral\SecurityBundle\Bridge\Admin\UserContentLanguageScope;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Component\DomCrawler\Crawler;

/**
 * The languages of a group: chosen in its form by a user who is not restricted, they become the languages of the content
 * of its users in the admin.
 */
#[CoversClass(GroupFormListener::class)]
#[CoversClass(UserContentLanguageScope::class)]
final class GroupLanguagesTest extends AdminWebTestCase
{
  /**
   * {@inheritDoc}
   */
  protected static function adminConfig(): array
  {
    return ['languages' => ['content' => ['en', 'fr', 'de']]];
  }

  /**
   * {@inheritDoc}
   */
  protected static function editorRoles(): array
  {
    return ['ROLE_SECURITY', 'ROLE_SECURITY_GROUPS', 'ROLE_SECURITY_GROUPS_EDIT'];
  }

  public function testTheLanguagesOfAGroup(): void
  {
    $group = $this->group('translators', []);
    $url = "/austral-admin/security/groups/{$group->getId()}/edit";
    $this->login('root');

    $crawler = $this->client->request('GET', $url);
    self::assertResponseIsSuccessful();
    self::assertSame(['English' => 'en', 'French' => 'fr', 'de' => 'de'], $this->choices($crawler), 'The languages of the content, named when the admin has their name.');

    $form = $crawler->filter('form[name="form"]')->form();
    $data = $form->getPhpValues();
    $data['form']['scopeLanguages'] = ['de', 'fr'];
    $this->client->request('POST', $form->getUri(), $data);
    self::assertResponseRedirects();
    self::assertSame(['de', 'fr'], $this->find('translators')->getScope(UserContentLanguageScope::KIND));

    $data['form']['scopeLanguages'] = [];
    $this->client->request('POST', $form->getUri(), $data);
    self::assertResponseRedirects();
    self::assertSame([], $this->find('translators')->getScopes(), 'No language: the group does not restrict them.');
  }

  public function testTheLanguagesOfTheContentOfHisUsers(): void
  {
    $this->find('editors')->setScope(UserContentLanguageScope::KIND, ['de', 'fr']);
    $this->doctrine()->flush();
    $this->login('editor');

    $crawler = $this->client->request('GET', '/austral-admin/security/groups');
    self::assertResponseIsSuccessful();
    self::assertSame(['fr', 'de'], $crawler->filter('.austral-admin-languages [data-language]')->each(static fn (Crawler $language): string => (string) $language->attr('data-language')), 'In the order of the configuration, without English.');

    $crawler = $this->client->request('GET', "/austral-admin/security/groups/{$this->find('editors')->getId()}/edit");
    self::assertResponseIsSuccessful();
    self::assertCount(0, $crawler->filter('[name="form[scopeLanguages][]"]'), 'Restricted: he would give the other languages, or all of them by emptying the field.');
  }

  /**
   * choices
   *
   * @param Crawler $crawler
   *
   * @return array<string, string> Name => language
   */
  private function choices(Crawler $crawler): array
  {
    $choices = [];
    $crawler->filter('select[name="form[scopeLanguages][]"] option')->each(static function (Crawler $option) use (&$choices): void {
      $choices[trim($option->text())] = (string) $option->attr('value');
    });

    return $choices;
  }

  /**
   * find
   *
   * @param string $keyname
   *
   * @return Group
   */
  private function find(string $keyname): Group
  {
    $this->doctrine()->clear();
    $group = $this->doctrine()->getRepository(Group::class)->findOneBy(['keyname' => $keyname]);
    self::assertInstanceOf(Group::class, $group);

    return $group;
  }
}
