# Austral Security

[![Version](https://img.shields.io/packagist/v/austral/security-bundle?label=version)](https://packagist.org/packages/austral/security-bundle)
[![CI](https://github.com/austral-project/security-bundle/actions/workflows/ci.yml/badge.svg?branch=4.x)](https://github.com/austral-project/security-bundle/actions/workflows/ci.yml)
[![PHP](https://img.shields.io/packagist/dependency-v/austral/security-bundle/php?version=4.x-dev)](https://packagist.org/packages/austral/security-bundle)
[![Symfony](https://img.shields.io/badge/symfony-7.4-black)](https://symfony.com/releases/7.4)
[![License](https://img.shields.io/github/license/austral-project/security-bundle)](LICENSE)

Austral users, roles and user groups

> This bundle is part of [Austral](https://github.com/austral-project), a modular back office and CMS for Symfony.

## Requirements

- PHP 8.4 or higher
- Symfony 7.4
- Doctrine ORM 3

## Installation

```bash
composer require austral/security-bundle
```

If you do not use Symfony Flex, register the bundle in `config/bundles.php`:

```php
return [
    // ...
    Austral\SecurityBundle\AustralSecurityBundle::class => ['all' => true],
];
```

The entities of the application extend the mapped superclasses of the bundle: copy them from `src/Skeleton/Entity`
to `src/Entity/Austral/SecurityBundle` (the entity-bundle initializer does it).

The firewall belongs to the application: the bundle gives the user provider, the user checker and the voter, the
application declares them in its `config/packages/security.yaml` (admin-bundle documents its firewall):

```yaml
security:
    role_hierarchy:
        ROLE_ROOT: [ ROLE_ADMIN_ACCESS, ROLE_USER_ACCESS ]

    password_hashers:
        App\Entity\Austral\SecurityBundle\User: 'auto'

    providers:
        austral_security_user:
            id: austral.security.user_provider

    firewalls:
        main:                                   # the firewall of the application
            provider:       austral_security_user
            user_checker:   austral.security.user_checker
            form_login:
                enable_csrf: true
            login_link:                         # optional, for the login link
                check_route:            app_login_link_check
                signature_properties:   [ id, email, password, isActive ]
                lifetime:               600
                max_uses:               1
                check_post_only:        true    # mail scanners do not use the link up
```

## Configuration

```yaml
# config/packages/austral_security.yaml
austral_security:
    entities:                   # classes of the application (the Doctrine associations are resolved to them)
        user:   App\Entity\Austral\SecurityBundle\User
        role:   App\Entity\Austral\SecurityBundle\Role
        group:  App\Entity\Austral\SecurityBundle\Group
        object_right: App\Entity\Austral\SecurityBundle\ObjectRight   # only for the rights by object
    password_reset:
        lifetime:           3600  # seconds a reset link is valid (60 minimum)
        request_interval:   60    # seconds before a new link (password reset or login link) for the same user
    two_factor:                   # see "Two-factor authentication"
        encryption_key:     '%env(default::AUSTRAL_TWO_FACTOR_KEY)%'
```

The login link has no configuration here: a firewall has it when it has `login_link` in `security.yaml` (lifetime
and number of uses set there), as for `remember_me`.

## Usage

### Users, roles and groups

A user has a type (`root`, `admin` or `user`, giving `ROLE_ROOT`, `ROLE_ADMIN_ACCESS` or `ROLE_USER_ACCESS`), its
own roles and the roles of its groups, with those of their parents. A root user has all the rights: the `RootVoter` grants him
every role.
Two exceptions: the attributes that tell how the user logged in (`IS_AUTHENTICATED_*`, `IS_REMEMBERED`,
`IS_IMPERSONATOR`, `PUBLIC_ACCESS`) are left to the voters of Symfony, and a root user has no right between the
password and the two-factor code.

```php
$users = $container->get('austral.entity_manager.user');

$user = $users->create(['email' => 'jane@austral.dev', 'username' => 'jane']);
$user->setPlainPassword('secret')->setIsActive(true)->setTypeUser(UserInterface::USER_TYPE_ADMIN);
$users->updateUser($user); // the plain password is hashed with the hasher of security.yaml, then cleared
```

From the command line (the password is asked, hidden, when `--password` is not given):

```bash
php bin/console austral:security:user --email=support@austral.dev --root --create --if-not-exist
php bin/console austral:security:user --email=jane@austral.dev   # new password of a user
```

An unknown email without `--create` asks for a confirmation. With `--no-interaction`, `--create` is required to create a user,
and `--password` to create him or to change his password: the command fails without them.

The login is the email (case insensitive) or the username. A disabled user cannot log in, and a user whose
password or roles change (type, roles, groups) or who is disabled is logged out at its next request: a right is removed
from the open sessions too.

The identifier of a user (`getUserIdentifier()`: session, "remember me" cookie, login link, trusted device) is its id, never a
value he chooses. The web debug toolbar of Symfony shows the username. A login gives one account only: a username or an email cannot be the id, the email or the username of
another account, compared trimmed and case insensitive. The forms of the back office and `austral:security:user` refuse it
with a message, and `LoginConflictListener` stops any other save before the database (`LoginConflictException`). Add the
constraint `UniqueLogin` to the forms of the application that write a username or an email:

```php
use Austral\SecurityBundle\Validator\UniqueLogin;

$builder->add('email', EmailType::class, ['constraints' => [new UniqueLogin(userId: $user->getId())]]);
```

The color of the avatar is a hexadecimal color (`#rgb` or `#rrggbb`): `setAvatarColor()` keeps nothing else.

#### Groups that inherit from other groups

A group can have parents (`Inherits from` in its form): it has their roles, with its own ones. "Contributor Nantes" inherits
from "Contributor" and adds a role; a role given to "Contributor" later is given to both.

- The roles are only added: a group cannot remove an inherited role. In the form, such a role is on, disabled, with the name
  of the groups that give it.
- A parent can have parents too. A loop is refused (`Group::addParent()` throws a `\LogicException`).
- `$group->getRoles()` has the own roles, `$group->getRolesArray()` the names of all the roles, `$group->getAllParents()` every
  parent.
- When a parent is deleted, its children stay and lose its roles.

### Password reset

The screens are those of admin-bundle; the bundle gives the mechanism. The link holds a random token: only its
hash is saved, it expires, it is used once, and nothing tells whether a login exists.

```php
$passwordReset = $container->get('austral.security.password_reset');

// "Forgot password" form: dispatches SecurityEvents::PASSWORD_RESET_REQUESTED with the link
$passwordReset->request($login, fn (string $token): string => $urlGenerator->generate('app_reset', ['token' => $token], UrlGeneratorInterface::ABSOLUTE_URL));

// Reset page
$user = $passwordReset->verify($token);           // null: invalid or expired link
$passwordReset->reset($token, $newPlainPassword); // dispatches SecurityEvents::PASSWORD_RESET
```

Send the email in a listener:

```php
#[AsEventListener(SecurityEvents::PASSWORD_RESET_REQUESTED)]
public function onPasswordResetRequested(PasswordResetRequestedEvent $event): void
{
    // $event->getUser(), $event->getUrl(), $event->getExpiresAt()
}
```

### Login link

The handlers of the firewalls with `login_link` are given to `LoginLinkRequester` by `LoginLinkHandlerPass`; the
page gives its firewall:

```php
$requester = $container->get('austral.security.login_link');
$requester->isEnabled('austral_admin');                  // false when the firewall has no login_link
$requester->request('austral_admin', $login, $request);
// dispatches SecurityEvents::LOGIN_LINK_REQUESTED (LoginLinkRequestedEvent: user, URL, expiry)
```

A user gets one link by `password_reset.request_interval`, as for the password reset (date of the last link in the cache pool
`cache.app`). `request()` answers the same in every case: nothing tells whether a login exists.

### Two-factor authentication

After the password or the login link, the user gives a second code. He chooses one method, never both:

- `totp`: the 6-digit code of an authenticator application (Google Authenticator, Bitwarden...);
- `email`: a 6-digit code sent to his email.

A method is enabled once its first code is confirmed; it then replaces the previous one. The user gets recovery codes:
they are shown once and each one works once, in place of the code. A trusted device does not ask for the code for 30
days. The login steps and the trusted devices are those of
[scheb/2fa-bundle](https://github.com/scheb/2fa), installed with the bundle.

Nothing changes until `SchebTwoFactorBundle` is enabled and the firewall has `two_factor`: without the bundle, the
configuration `two_factor` has no effect. The columns `two_factor_*` of
the users are needed in every case (see [UPGRADE-4.0](UPGRADE-4.0.md)). For the back office, follow the steps of the
README of admin-bundle, which has the pages.

**1. Enable the bundle** in `config/bundles.php`:

```php
Scheb\TwoFactorBundle\SchebTwoFactorBundle::class => ['all' => true],
```

**2. Generate the key** that encrypts the secrets, and keep it out of the repository (`.env.local`, secrets of the
server):

```bash
openssl rand -base64 32
```

```dotenv
AUSTRAL_TWO_FACTOR_KEY=
```

**3. Configure**; only `encryption_key` has no usable default:

```yaml
# config/packages/austral_security.yaml
austral_security:
    two_factor:
        methods:            [ totp, email ]   # methods a user can enable, one at a time
        issuer:             Austral           # name of the account in the authenticator application
        encryption_key:     '%env(default::AUSTRAL_TWO_FACTOR_KEY)%'   # 32 random bytes in base64
        required_roles:     [ ]               # the users with one of these roles must enable a method
        recovery_codes:     10                # number of recovery codes (1 to 50)
        email_code:
            lifetime:       600               # seconds a code sent by email is valid (60 minimum)
            interval:       60                # seconds before a new code can be sent, less than the lifetime
        attempts:
            limit:          5                 # codes a user can give in the interval, all his sessions together
            interval:       900               # seconds (60 minimum)
```

**4. Add `two_factor` to the firewall**. The one of admin-bundle:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        austral_admin:
            # ...
            two_factor:
                auth_form_path:         austral_admin_security_two_factor
                check_path:             austral_admin_security_two_factor_check
                default_target_path:    austral_admin_index
                enable_csrf:            true
            remember_me:
                # ...
                signature_properties:   [ password, isActive, trustedTokenVersion ]
    access_control:
        # before the other rules of the admin
        - { path: '^%austral_admin.path%/login/2fa', roles: IS_AUTHENTICATED_2FA_IN_PROGRESS }
```

`trustedTokenVersion` changes with the method: the "remember me" cookies made before stop working. The trusted devices
are signed with a key made from `framework.secret` (`APP_SECRET`), which must be set. Change their duration with
`scheb_two_factor.trusted_device.lifetime` (seconds). A new password keeps the trusted
devices, unless the user checks "Forget my trusted devices" ("my account" and password reset pages of the back office).

#### Codes by email

The method `email` is offered only when a listener of `SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED` sends the code.
admin-bundle has one, with symfony/mailer and `austral_admin.mail.from`. For another application:

```php
#[AsEventListener(SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED)]
public function onTwoFactorEmailCodeRequested(TwoFactorEmailCodeRequestedEvent $event): void
{
    // $event->getUser(), $event->getCode(), $event->getExpiresAt()
}
```

#### Required roles

`required_roles: [ ROLE_ADMIN_ACCESS ]` makes a method mandatory for the users with this role, role hierarchy included
(`ROLE_ROOT` too, with the hierarchy above). They cannot disable it. admin-bundle redirects those who have no method to
"my account", where they enable one; on another firewall, the application does it with `isSetupRequired($user)`.

A method removed from `methods` can no longer be enabled, but the users who have it keep it. Only a user with a required
role must then choose another one.

#### A user who lost his phone

He logs in with a recovery code. Without recovery code, a root user removes his method from his page in the back office,
or from the command line:

```bash
php bin/console austral:security:two-factor --email=jane@austral.dev           # method, date, codes left, required
php bin/console austral:security:two-factor --email=jane@austral.dev --reset   # removes the method
```

`--reset` also removes the recovery codes and the trusted devices, and logs the user out. When a method is required, he
enables one at his next login.

#### Lost or changed key

The key encrypts the secrets of the applications and makes the fingerprints of the recovery codes and of the codes by
email. There is no fallback on `kernel.secret` and no re-encryption. When the key is missing, the users with a method
cannot log in: the page says that the two-factor authentication is not available, and the reason is logged (`critical`).

After a new key:

- the users with an application can no longer log in, and their recovery codes are lost: run `--reset` for each of them,
  then they enable a method again;
- the users with the codes by email still log in; their recovery codes are lost, they create new ones.

To rotate the key, warn the users, replace it, then run `--reset` for each user with an application, root included. Do
it from a server where you can run the console.

#### Service and events

`austral.security.two_factor` is the `TwoFactorManager` (it exists only with `SchebTwoFactorBundle`):

| Method | |
|---|---|
| `getMethods()` | methods a user can enable |
| `isRequired($user)`, `isSetupRequired($user)` | a role needs a method; the user has none yet |
| `startTotp($user)`, `getPendingTotp($user)` | `TotpSetup` (`secret`, `uri` of the QR code) of a new application |
| `startEmail($user)`, `sendEmailCode($user)` | send a code; `false` when the last one was sent too recently |
| `confirm($user, $method, $code)` | enables the method, returns the recovery codes |
| `verify($user, $code)`, `useRecoveryCode($user, $code)` | check a code and use it up |
| `regenerateRecoveryCodes($user)` | new recovery codes, the previous ones stop working |
| `forgetTrustedDevices($user)` | asks for the code again on every device and closes the other sessions; save the user before |
| `disable($user)`, `reset($user)` | by the user himself (refused when required); by an administrator |

The manager does not ask for the password: check it before `startTotp()`, `startEmail()`, `regenerateRecoveryCodes()` and
`disable()`. A code that is refused throws `InvalidTwoFactorCodeException` in `confirm()`; too many codes throw
`TooManyTwoFactorAttemptsException`; a missing or wrong key throws `TwoFactorKeyException`.

| Event (`SecurityEvents`) | Object | |
|---|---|---|
| `TWO_FACTOR_EMAIL_CODE_REQUESTED` (`austral.security.two_factor.email_code_requested`) | `TwoFactorEmailCodeRequestedEvent` | a code must be sent to the user |
| `TWO_FACTOR_ENABLED` (`austral.security.two_factor.enabled`) | `TwoFactorEvent` | a method was enabled or replaced (`getMethod()`, `getPreviousMethod()`) |
| `TWO_FACTOR_DISABLED` (`austral.security.two_factor.disabled`) | `TwoFactorEvent` | the method was removed, by the user or an administrator (`getMethod()` is null) |

### Rights by object

With the rights by object of admin-bundle, a user works only on the objects that he owns and on those given to one of his
groups. admin-bundle has the option and applies it (see its README, "Rights by object"); this bundle has the data: the
entity `ObjectRight` and the rule `OwnerObjectRight`. Nothing changes until a module enables the option.

**1. Create the entity** `App\Entity\Austral\SecurityBundle\ObjectRight` from `src/Skeleton/Entity/ObjectRight.php` (the
Flex recipe copies it), then its tables `austral_security_object_right` and `austral_security_object_right_group`:

```bash
php bin/console doctrine:migrations:diff
php bin/console doctrine:migrations:migrate
```

An application that does not use these rights can delete this entity: the bundle works without it.

**2. Enable the option** on a module:

```yaml
# config/packages/austral_admin.yaml
austral_admin:
    modules:
        pages:
            objectRights: true
```

**3. Give the role `_ALL_OBJECTS`** (`ROLE_PAGES_ALL_OBJECTS`, "See all the objects" in the form of a group) to the users who
must see everything. `php bin/console austral:admin:roles` creates it.

> **The objects that already exist have no owner.** After step 2, only the users with `_ALL_OBJECTS` and the root users
> see them. Give them an owner or groups before the others need them.

What happens then:

- The user who creates or duplicates an object is its owner. The groups of the source are not copied.
- The form of an object has the fieldset "Access to this object" (owner and groups), only for a user with `_ALL_OBJECTS`.
  The owners offered are the active administrators; the root users are offered to a root user only.
- The groups offered are those with "Can be used to share" (`Group::setIsShareable()`), off by default, and those the object
  already has. **Check it on at least one group, otherwise the list is empty.** It changes the list only: a group without it
  keeps the access already given. A group without any role can be a team, only used to share.
- An object given to a group is open to the users of the groups that inherit from it. Given to "Contributor", it is open to
  "Contributor Nantes"; given to "Contributor Nantes", it is not open to "Contributor".
- With `objectRightsSharing: true` on the module, the owner of an object has this fieldset too, with the groups only: his
  groups and their parents, when they can be used to share. The other groups of the object, chosen by a user with
  `_ALL_OBJECTS`, are kept and a text says that they exist. A user who has access by a group does not change the sharing.
- A right gives no role: the owner of a page still needs `ROLE_PAGES_EDIT` to change it.
- A right belongs to the object, not to the module: it is the same in every module of the same entity.
- When the owner is deleted, the object has no owner. When a group is deleted, it leaves the rights.
- When an object is deleted, its right is deleted with it. An object in the trash of trash-bundle keeps its right.

To give the rights by code, for example to the existing objects:

```php
$rights = $container->get('austral.entity_manager.object_right');

// $page is saved, $user and $group are entities managed by Doctrine
$right = $rights->retrieveByObject($page) ?? $rights->create()
    ->setModule('pages')
    ->setObjectClass($rights->objectClass($page))
    ->setObjectId((string) $rights->objectId($page));
$rights->update($right->setOwner($user)->addGroup($group));
```

The entity must have one identifier, a string or an integer (type `guid` included). With a composite identifier, or a binary
one (types `uuid` and `ulid` of Symfony), the first query of the module throws a `\LogicException`: set
`objectRights: false` on this module.

With mcp-bundle, the AI of a user has the same objects as him. An object that he cannot use is "not found" for the AI.

To replace the rule by your own, do not create the entity `ObjectRight` and register a service that implements
`ObjectRightRuleInterface`. With both, an object must be accepted by both.

### Scopes of the groups

A group can restrict its users to a part of the content: its scopes, by kind (`GroupInterface::getScopes()`, column
`scopes`, JSON). security-bundle only stores them; the bundles that restrict their content give the kind and the field
of the form of a group, e.g. domain-bundle with the kind `domains` (the domains of a group: its users only see these
domains and their content).

`UserScopes::get($kind)` gives the values allowed to the current user: those of his groups that have this kind. A group
without this kind does not count: a user in a group "Editors" (roles only) and in a group "Site A" (domains: A) is
restricted to A, and with a group "Site B" too, to A and B. When none of his groups has this kind, the user is not
restricted (`null`), as before the scopes; neither is a root user. The groups of the user only count, not their parents.

```php
$domains = $userScopes->get('domains'); // null: every domain
```

With admin-bundle and two languages of the content or more, the form of a group has the field "Languages" (kind
`languages`): its users only see the content in these languages (`Bridge\Admin\UserContentLanguageScope`, a scope of
the languages of the content of admin-bundle). A user restricted to some languages does not see the field.

### Back office (admin-bundle)

With admin-bundle, the bridge `src/Bridge/Admin` adds the modules `security/admin-users`, `security/users`,
`security/groups` and `security/roles` (their Admin classes and `Bridge/Admin/austral_admin.yaml`). The bridge
is loaded only when `AustralAdminBundle` is enabled; the login pages are in admin-bundle.

- **My account** (module `account`, `AccountAdmin`): the form of the page "my account" of admin-bundle (`/me`), with
  the user of the session: name, login, password (the current password required to change it), language and theme of the
  interface. Every query of the module is restricted to that user, whatever his roles; the module is not in the
  navigation and has no create, duplicate, delete nor toggle. Extend `AccountAdmin` and set it as the `class` of
  the module `account` to change the fields.
  The current password is also required to change the email: the reset links, the login links and the two-factor codes
  are sent to it. The check is done again before the save: a form sent without the field `currentPassword` (PATCH, e.g.
  mcp-bundle) cannot change the email or the password (`AccessDeniedException`).

- **Administrators** (types admin and root) and **users** (type user): list, filters, export CSV / JSON, the
  switch "enabled" in the list.
- **Groups**: the groups it inherits from, the roles of the admin modules as switches, by module; a role missing in the
  database is created when it is given. The switch "Can be used to share" is for the rights by object.
- **Roles**: the roles saved in the database.

A user who is not root does not see the root users, does not give the type root, gives only the groups and the
roles he has (those he cannot give stay on the account), and does not turn a role into another one; nobody
disables or deletes his own account.

The account of a user who has a role he does not have is protected: he does not change its email, its username, its password,
its status, its type, its roles nor its groups, and does not delete nor duplicate it. `ROLE_USER_ACCESS`, the role of the
type user, is left out. The fields and the actions are hidden, and the requests sent by hand are refused (403, or 422 for a
field that is not in the form). In the same way, he does not change the roles of a group that has a role he does not have,
does not delete nor duplicate it, does not attach it as a parent, and does not delete a role he does not have. The roles that
come from the parents count as the others. "Delete all" (`truncate: true`, disabled by
default) stops with a 403 at the first protected account or group: by batches of 100, the previous batches are deleted.

A group or a role he has entirely can still be changed or deleted, also when one of its users has more rights than him.

The roles of the modules are those of 3.1 (`ROLE_SECURITY_ADMIN_USERS`,
`ROLE_SECURITY_USERS_EDIT`...).

On his own page in these modules, a user has no email, username nor password field: he changes them in "my account". Only
a root user changes the email of a user who receives his two-factor codes by email. With
`austral_admin.security.two_factor: true`, a root user has the action "Remove the two-factor authentication" on the page
of another user who has a method.

The application changes or disables the modules in `config/packages/austral_admin.yaml`:

```yaml
austral_admin:
    modules:
        security:
            children:
                user:  { enabled: false }
                admin-user: { downloadFormats: [ csv ] }
```

### Services

| Service | |
|---|---|
| `austral.entity_manager.user`, `.role`, `.group` | entity managers |
| `austral.entity_manager.object_right` | entity manager of the rights by object, only when the entity `ObjectRight` exists |
| `austral.security.user_provider` | user provider of `security.yaml` |
| `austral.security.user_checker` | user checker of `security.yaml` |
| `austral.security.password_updater` | hashes the plain password of a user |
| `austral.security.password_reset` | `PasswordResetManager` |
| `austral.security.login_link` | `LoginLinkRequester` |
| `austral.security.two_factor` | `TwoFactorManager`, only with `SchebTwoFactorBundle` |

## Documentation

The full documentation is available at https://austral.dev.

## Versions

| Bundle | Symfony | PHP | Branch |
|--------|---------|-----|---------|
| 4.x    | 7.4     | ≥ 8.4 | `4.x` |
| 3.1    | 5.4 / 6.4 | ≥ 8.0 | `3.1` (maintenance) |

See the [CHANGELOG](CHANGELOG.md) and, to upgrade from 3.1, [UPGRADE-4.0](UPGRADE-4.0.md).

## Contributing

Contributions are welcome: see the [contributing guide](https://github.com/austral-project/.github/blob/master/CONTRIBUTING.md). To report a security issue, follow the [security policy](https://github.com/austral-project/.github/blob/master/SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).

## Credits

Created by [Matthieu Beurel](https://www.mbeurel.com). Sponsored by [Yipikai Studio](https://yipikai.studio).

Austral V4 is designed and maintained by Matthieu Beurel. Parts of the code, tests and documentation were written with the assistance of Claude (Anthropic); every change is reviewed by the maintainer.
