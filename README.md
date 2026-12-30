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
        passkey: App\Entity\Austral\SecurityBundle\Passkey            # only for the passkeys
    password_reset:
        lifetime:           3600  # seconds a reset link is valid (60 minimum)
        request_interval:   60    # seconds before a new link (password reset or login link) for the same user
    two_factor:                   # see "Two-factor authentication"
        encryption_key:     '%env(default::AUSTRAL_TWO_FACTOR_KEY)%'
    passkey:                      # see "Passkeys"
        relying_party_name: Austral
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

The color of the avatar is a hexadecimal color (`#rgb` or `#rrggbb`): `setAvatarColor()` keeps nothing else. With admin-bundle, the picture and
the color are in the forms "my account", users and administrators; the color is behind the initials, without picture.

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
A user with a passkey has no method to enable, but he must then log in with it: see "Passkeys".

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
enables one at his next login. If he has a passkey, he must log in with it: his password is refused (see "Passkeys").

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
| `isRequired($user)`, `isSetupRequired($user)` | a role needs a method; the user has none yet, and no passkey |
| `isPasskeyRequired($user)` | a role needs a method, the user has none but he has a passkey: he must log in with it |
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

### Passkeys

A passkey replaces the password at the login: the user unlocks his device (fingerprint, face, code), and the two-factor code
is not asked. The password stays: a login with it asks for the code, as before. A user can have several passkeys, each one
with a name and the date of its last use. The checks are those of
[web-auth/webauthn-lib](https://github.com/web-auth/webauthn-lib), installed with the bundle.

They are optional, and work with or without `SchebTwoFactorBundle`. This bundle has the login and the data, not the pages:
those of the back office belong to admin-bundle (`austral_admin.security.passkey: true`, section "Passkeys" of its README).

#### Passkeys and required roles

A passkey is enough for a role of `two_factor.required_roles`: the user has no method to enable. What a user with a required
role can do:

| Passkey | Two-factor method | Login with the password or the login link | Login with the passkey |
|---|---|---|---|
| no | no | accepted, he must enable a method | |
| no | yes | the code is asked | |
| yes | yes | the code is asked | accepted, no code |
| yes | no | **refused**: "Log in with your passkey." | accepted, no code |

Without this refusal, someone who stole the password could log in and enable a method of his own. The message is shown only
when the password is right. A method that is no longer in `two_factor.methods` counts as no method.

The refusal comes from `austral.security.user_checker`, on every firewall that has it, also those without `passkey`. It does
not apply to `switch_user` nor to a stateless firewall. The "remember me" cookies of the refused users are accepted only on
the firewalls that sign `trustedTokenVersion` (step 2 below). A user without a required role is never refused.

#### Set up the passkeys

**1. Create the entity** `App\Entity\Austral\SecurityBundle\Passkey` from `src/Skeleton/Entity/Passkey.php`, then its table
`austral_security_passkey`; no other table changes:

```bash
php bin/console doctrine:migrations:diff
php bin/console doctrine:migrations:migrate
```

An application that does not use the passkeys does not need this entity. When the entity exists, its table must exist too.

**2. Add `passkey` to the firewall** where the users log in, and a route for its `check_path`:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            # ...
            user_checker:               austral.security.user_checker
            passkey:                    # login_path, default_target_path, use_referer... as for form_login
                login_path:             app_login
                check_path:             app_login_passkey       # POST only
                default_target_path:    app_home
            remember_me:                # only if the firewall has it
                # ...
                signature_properties:   [ password, isActive, trustedTokenVersion ]

# config/routes.yaml
app_login_passkey:                      # no controller: the firewall answers
    path:       /login/passkey
    methods:    [ POST ]
```

`trustedTokenVersion` changes when a passkey is added or removed: the "remember me" cookies made before stop working. The
firewalls with the same `context` need the same `user_checker` (if they log users in) and the same `signature_properties` (if
they have `remember_me`). The container does not compile when one of them is missing, when the entity does not exist, or when
`remember_me` has a `service` of the application.

**3. Give the hosts of the application**, exactly. Do it in every case: without `relying_party_id`, the domain of a passkey
is the host of the request.

```yaml
# config/packages/framework.yaml
framework:
    trusted_hosts: [ '^www\.austral-docs\.test$', '^admin\.austral-docs\.test$' ]
```

**4. Configure**; every option has a default:

```yaml
# config/packages/austral_security.yaml
austral_security:
    passkey:
        relying_party_id:       ~           # domain of the passkeys; by default, the host of the page
        relying_party_name:     Austral     # name of the site, shown by some browsers
```

A passkey works only on the domain where it was added. To share the passkeys between subdomains, set the parent domain
(`relying_party_id: austral-docs.test`) before the first passkey: after a change, the previous passkeys no longer work.
`framework.trusted_hosts` is then **required**, with the exact hosts and never a pattern for every subdomain
(`^.+\.austral-docs\.test$`): the page of another subdomain could ask for a passkey and use it to log in here.

The pages must be in HTTPS, except on `localhost`. Behind a proxy, check `framework.trusted_proxies`. A page without HTTPS or
on a host outside `relying_party_id`, or `relying_party_id` without `trusted_hosts`, throws a `\LogicException`.

#### Use them in a page

`austral.security.passkey` is the `PasskeyManager` (it exists only with the entity `Passkey`). It does not ask for the
password: the page checks the current password before `startRegistration()`, and saves the user before `register()`,
`remove()` and `removeAll()`, which read him again from the database.

```php
$passkeys = $container->get('austral.security.passkey');

// Add a passkey: the page has checked the current password
$options = $passkeys->startRegistration($user, $request);           // JSON for navigator.credentials.create()
try
{
    $passkeys->register($user, $request, $response, $name);         // $response: JSON given by the browser
}
catch (InvalidPasskeyException)
{
    // refused: expired, already used, already registered...
}

// List: getName(), getRelyingPartyId(), getCreatedAt(), getLastUsedAt()
$list = $passkeys->selectByUser($user);

// Remove: retrieveByUser() gives null for the passkey of another user
$passkey = $passkeys->retrieveByUser($user, $id);
if (null !== $passkey)
{
    $passkeys->remove($passkey);
}

// Login page, open to everyone
$options = $passkeys->startLogin($request);                         // JSON for navigator.credentials.get()
```

The login page then sends a POST form to `check_path`, with the JSON given by the browser in `_passkey` and the CSRF token
`passkey` (`csrf_token('passkey')`) in `_csrf_token`. A refused passkey always gives the same message, "Invalid passkey.";
the reason is in the log (`warning`). This message and "Log in with your passkey." are in the domain `security` (en/fr).

The options are kept in the session, for 10 minutes and one use. The name has 1 to 255 characters: check it before,
`register()` throws an `\InvalidArgumentException` otherwise.

Adding or removing a passkey closes the other sessions of the user, and forgets his trusted devices and his "remember me"
cookies.

| Event (`SecurityEvents`) | Object | |
|---|---|---|
| `PASSKEY_ADDED` (`austral.security.passkey.added`) | `PasskeyEvent` | a passkey was added (`getUser()`, `getPasskey()`) |
| `PASSKEY_REMOVED` (`austral.security.passkey.removed`) | `PasskeyEvent` | a passkey was removed, one event for each |

#### Log in a computer with a phone

For a computer that has no passkey of its own and cannot reach the phone, e.g. Firefox on Linux or a computer without Bluetooth.
The computer shows a QR code and a number; the user scans the code with his phone, chooses the same number and unlocks the
passkey of the phone; the computer is logged in. He types no username, and the phone is not logged in.

It is not the QR code that some browsers show for a passkey: that one belongs to the browser and needs Bluetooth on both devices,
to prove that they are close. This one is a page of the site, for every browser; the network and the number replace this proof,
less strongly (see "Security of the login with a phone").

The user needs a passkey of the site on his phone, added before, and the phone must open the site in HTTPS, on the same host as
the computer.

**1. Set up the passkeys** (above), then **add `passkey_phone` to the firewall**, and a route for its `check_path`. It has the
options and the conditions of `passkey`; no table, no migration:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            # ...
            user_checker:               austral.security.user_checker
            passkey:
                login_path:             app_login
                check_path:             app_login_passkey
                default_target_path:    app_home
            passkey_phone:
                login_path:             app_login
                check_path:             app_login_phone_check   # POST only
                default_target_path:    app_home
            remember_me:                # only if the firewall has it
                # ...
                signature_properties:   [ password, isActive, trustedTokenVersion ]

# config/routes.yaml
app_login_phone_check:                  # no controller: the firewall answers
    path:       /login/phone/check
    methods:    [ POST ]
```

**2. Behind a proxy, declare it** (load balancer, Traefik, CDN...). Without it, every phone is "on another network":

```yaml
# config/packages/framework.yaml
framework:
    trusted_proxies: '10.0.0.0/8'       # the addresses of your proxies only
    trusted_headers: [ 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-port' ]
```

**3. Configure**; every option has a default:

```yaml
# config/packages/austral_security.yaml
austral_security:
    passkey:
        phone:
            lifetime:       120     # seconds to answer with the phone, or for each step of a passkey added on it (60 to 600)
            unlock_network: true    # false: a phone on another network is always refused
```

The logins are kept in `cache.app`: with several servers, this pool must be shared (Redis, database...), as the sessions.

##### Same network

The phone and the computer must have the same public IPv4 address, or IPv6 addresses of the same /64. Otherwise the phone is
blocked; its user can unlock it himself, unless `unlock_network` is `false`. The server checks it again with the answer.

An address that is not reliable is never the same network, even when both devices are on the same Wi-Fi:

- a private or local address (site opened from the local network, a VPN, `localhost`);
- a proxy that is not in `trusted_proxies`: the request has `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Proto`,
  `X-Forwarded-Host` or `Via`. A proxy that adds none of them cannot be detected: everyone would have its address, so declare it;
- a trusted proxy that does not give the address of its client, or gives several.

A phone on its mobile network, or one device in IPv4 and the other in IPv6, is on another network too. With `unlock_network:
false`, these users cannot log in with their phone: check the addresses first.

##### Use it in a page

admin-bundle has the pages of the back office. Elsewhere, `austral.security.phone_login` is the `PhoneLoginManager` (it exists
only with the entity `Passkey`). The application has the pages and makes the QR code:

```php
$phoneLogins = $container->get('austral.security.phone_login');

// Page of the computer: the login of its session, or a new one
try
{
    $login = $phoneLogins->current($request) ?? $phoneLogins->start($request);
}
catch (TooManyPhoneLoginsException $exception)
{
    // 429, with $exception->getInterval() in Retry-After
}
// Show $login->number, and a QR code with the absolute URL of the page of the phone, which has $login->id

// Asked by the page of the computer every few seconds: pending, approved or refused
$status = $phoneLogins->current($request)?->status;                 // null: expired

// Page of the phone, open to everyone
$login = $phoneLogins->retrieve($id);                               // null: unknown, expired or already answered, stop here
$isSameNetwork = $phoneLogins->isSameNetwork($login, $request);     // false: warn, and hide the numbers
$canUnlock = $phoneLogins->isUnlockAllowed();
// Show $login->userAgent, $login->ip (null: not reliable), $login->createdAt and the numbers of $login->choices
$options = $passkeys->startLogin($request);                         // JSON for navigator.credentials.get()

// Answer of the phone, in POST with a CSRF token
try
{
    $phoneLogins->approve($request, $id, $number, $response, $unlock);  // $unlock: the user accepted another network
}
catch (InvalidPhoneLoginException)
{
    // wrong number: the login is refused for good; otherwise the user can try again while retrieve() gives the login
}
$phoneLogins->refuse($id);                                          // button "This wasn't me"
```

Once the status is `approved`, the page of the computer sends a POST form to `check_path`, with the CSRF token `passkey_phone`
(`csrf_token('passkey_phone')`) in `_csrf_token` and, if wanted, `_remember_me`. A refusal always gives the same message, "The
login with the passkey of your phone was not accepted." (domain `security`, en/fr); the reason is in the log (`warning`).

The id is in the URL of the phone: send the pages that have it with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
`start()` gives the session a new id: call it before the page is sent.

##### Security of the login with a phone

- A login works once, for the session that started it only: the QR code alone logs nobody in. A new login of the session replaces
  the previous one, a wrong number refuses it, and an answer never makes it longer.
- The computer is logged in as with a passkey: the two-factor code is not asked, the user checker and the login throttling of
  the firewall apply. See "Passkeys and required roles".
- A network can start 30 logins in 10 minutes. Behind a proxy that is not declared, all the visitors share this limit.

What it does not prevent:

- **A relay**: someone starts a login on his own computer, and sends the QR code and the number to a user, live. If the user
  confirms, he opens his account to this person. The network check stops it, unless the user unlocks it or both are on the same
  network (office, public Wi-Fi). A passkey used by the browser of the computer resists it. For a sensitive site, set
  `unlock_network: false`, or do not add `passkey_phone`.
- **The limit used up**: a page of another site, opened on the same network, can start logins until the limit. The login with a
  phone is then refused for 10 minutes at most; the other logins still work.

#### Add a passkey on a phone from a computer

For the same browsers: a user logged in on a computer adds the passkey of his phone, without logging in on the phone.
`austral.security.phone_registration` is the `PhoneRegistrationManager`; admin-bundle has the pages of the back office. It has the
options `austral_security.passkey.phone`, the rule of the network and the conditions (HTTPS, same host, shared `cache.app`) of
the login with a phone, but needs no authenticator in the firewall.

```php
$registrations = $container->get('austral.security.phone_registration');

// Computer: the user of the session, once his current password is checked
$registration = $registrations->start($request, $user);     // TooManyPhoneRegistrationsException: 30 in 10 minutes by network
// Show a QR code with the absolute URL of the page of the phone, which has $registration->id
$registration = $registrations->current($request, $user);   // null: expired. The page asks for its status

// Phone, open to everyone: show $account, and claim() in POST only (a preview of the link must not take the code)
$registration = $registrations->retrieve($id);              // null: unknown, expired or taken by another phone
$isAccepted = $registrations->isAccepted($registration, $request);  // false: another network, with unlock_network: false
$registration = $registrations->claim($request, $id);       // show $registration->number; the session gets a new id

// Computer: "claimed". Show $registration->userAgent, and the numbers of $registration->choices
$registrations->unlock($request, $user);                    // when $registration->isSameNetwork is false, after a warning
$registrations->confirm($request, $user, $number);          // a wrong number refuses the registration for good
$registrations->refuse($request, $user);                    // "It is not my phone"

// Phone: "confirmed"
$options = $registrations->claimed($request, $id)?->options;    // JSON for navigator.credentials.create()
$registrations->complete($request, $id, $response);

// Computer: "completed"
$registrations->register($request, $user, $name);           // InvalidPasskeyException when the passkey is not accepted
```

The other steps throw an `InvalidPhoneRegistrationException`. Send every action in POST with a CSRF token, and the pages that have
the id with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

- **The phone shows the number, the computer chooses it**: someone who sees the QR code can take it with his own phone, but he
  does not see the computer, and the user does not find the number of his own phone. The numbers are three: a user who chooses one
  at random accepts the wrong phone one time in three. The browser and the system of the phone help him to refuse.
- The passkey is given to the phone after this choice, and saved by the computer: the QR code alone changes nothing.
- The page of the phone shows the account before it continues: someone could send his own QR code to a user, who would then have
  a passkey of the account of this person on his phone.

#### A user who lost his device

He logs in with another passkey, or with his password unless it is refused (see "Passkeys and required roles"). In
the back office, a root user removes his passkeys on his page (action "Remove the passkeys"). The command shows them, or
removes them all and closes his sessions:

```bash
php bin/console austral:security:passkey jane@austral.dev            # name, domain, dates
php bin/console austral:security:passkey jane@austral.dev --remove   # removes all of them
```

He then logs in with his password. When a method is required and he has none, he enables one, as a user without passkey.

#### Limits

- **Database copied to another domain** (staging, local copy): the passkeys do not work there. A user who must log in with his
  passkey cannot log in at all: run `austral:security:passkey <login> --remove` on the copy, never on the original.
- **Obligation added after the passkey**: a "remember me" cookie opened with the password before still works until it expires,
  and so does a session opened before a change of `required_roles`. To close them, call `forgetTrustedDevices($user)` of
  `austral.security.two_factor`.
- **Password reset**: a new password does not remove the passkeys. For an account that may be stolen, remove them too, with the
  action of the back office, the command or `removeAll($user)`.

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
  interface, picture and color of the avatar. Every query of the module is restricted to that user, whatever his roles; the module is not in the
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
of another user who has a method. With `austral_admin.security.passkey: true`, he also has the action "Remove the passkeys"
on the page of another user who has a passkey.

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
| `austral.entity_manager.passkey` | entity manager of the passkeys, only when the entity `Passkey` exists |
| `austral.security.user_provider` | user provider of `security.yaml` |
| `austral.security.user_checker` | user checker of `security.yaml` |
| `austral.security.password_updater` | hashes the plain password of a user |
| `austral.security.password_reset` | `PasswordResetManager` |
| `austral.security.login_link` | `LoginLinkRequester` |
| `austral.security.two_factor` | `TwoFactorManager`, only with `SchebTwoFactorBundle` |
| `austral.security.passkey` | `PasskeyManager`, only when the entity `Passkey` exists |
| `austral.security.phone_login` | `PhoneLoginManager`, only when the entity `Passkey` exists |
| `austral.security.phone_registration` | `PhoneRegistrationManager`, only when the entity `Passkey` exists |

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
