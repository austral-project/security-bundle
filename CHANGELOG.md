# Changelog

All notable changes to this bundle are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). All Austral bundles share the same major and minor version.

## [Unreleased]

The bundle is rewritten for 4.0: it keeps the users, roles and groups, the user provider and the password
mechanisms; the login page and the screens move to admin-bundle, the admin modules to the bridge
`Bridge/Admin`. See UPGRADE-4.0.

### Added

- Picture and color of the avatar (`avatar`, `avatarColor`) in the forms "my account", users and administrators (`Bridge\Admin\AvatarFieldsTrait`); a value that is not a hexadecimal color is refused. Texts `fields.avatarPicture`, `helpers.avatarColor`, `errors.avatarColor` (en/fr)
- Scopes of the groups: a group restricts its users to a part of the content, by kind (column `scopes`, JSON, nullable; `GroupInterface::getScopes()`, `getScope()`, `setScope()`), read with `UserScopes::get($kind)`: the values of the groups of the user that have this kind, `null` when none of them has it or for a root user (nothing restricted, as before). The kinds and their fields come from the other bundles (domain-bundle: `domains`).
- Languages of a group, with admin-bundle and two languages of the content or more: field "Languages" of the form of a group (`Bridge\Admin\GroupFormListener`, kind `languages`), hidden from a user restricted to some languages; its users only see the content in these languages (`Bridge\Admin\UserContentLanguageScope`, tag `austral.admin.content_language_scope` of admin-bundle). Texts `fieldset.scope`, `fields.scopeLanguages.*` (en/fr)
- The web debug toolbar and the profiler of Symfony show the username of the user, not his identifier, which is his id (`ProfilerTokenStorage`)
- Groups that inherit from other groups: `Group::getParents()`, `addParent()`, `removeParent()`, `getAllParents()`, table `austral_security_group_parent`; field "Inherits from" and inherited roles shown in the module of the groups. See UPGRADE-4.0: the migration comes before the new code
- `Group::getIsShareable()` / `setIsShareable()` (column `is_shareable`, false by default): the groups offered to share an object. An object given to a group is open to the groups that inherit from it (`OwnerObjectRight::groups()`)
- Option `objectRightsSharing` of a module of admin-bundle: the owner of an object shares it with his own groups
- A username or an email gives one account only: it cannot be the id, the email or the username of another account, compared
  trimmed and case insensitive (the values of the account itself are allowed: a username can be its own email)
  - Constraint `Validator\UniqueLogin` (`UniqueLoginValidator`, tag `validator.constraint_validator`), option `userId`
    (the user who has the value; without it, the object validated or nobody); message `errors.login.used` (en/fr, domains
    `validators` and `austral`)
  - On the fields `username` and `email` of the modules of the users and administrators (`AbstractUserAdmin`) and of
    "my account" (`AccountAdmin`)
  - `austral:security:user` refuses to create a user whose username or email is the login of another account
  - `Listener\LoginConflictListener` (Doctrine `onFlush`): a new or changed username or email that is the login or the id
    of another account stops the flush with a `LoginConflictException`, whatever saves the user (API, import...); the
    users of the same flush are compared with their values in memory
  - `UserRepository::retrieveLoginConflict()` and `UserEntityManagerInterface::retrieveLoginConflict()`
  - Dependency symfony/validator
- `UserInterface::AVATAR_COLOR_PATTERN`: the color of an avatar is a hexadecimal color (`#rgb` or `#rrggbb`)
- Rights by object of the modules of admin-bundle (option `objectRights`): a user works on the objects that he owns and on those of his groups. See the README, "Rights by object"
  - Entity `ObjectRight` (mapped superclass, interface, repository, `ObjectRightEntityManager`, skeleton), tables `austral_security_object_right` and `austral_security_object_right_group`; optional, needed only when a module enables the option
  - Configuration `austral_security.entities.object_right`
  - `Bridge\Admin\ObjectRight\OwnerObjectRight`, the rule given to admin-bundle (tag `austral.admin.object_right`)
  - `ObjectRightListener`: the user who creates or duplicates an object is its owner; fieldset `objectRight` in the forms, for the users with the role `_ALL_OBJECTS`
  - `ObjectRightRemovalListener`: the right is deleted with its object
  - `ObjectRightPass`: the compilation of the container fails when a module enables the option and the entity does not exist, unless the application has its own rule
  - Translations `roles.all-objects`, `fieldset.objectRight`, `fields.objectRightOwner` and `fields.objectRightGroups`
- Dashboard, as in 3.1: the actions "Add an administrator" and "Add a user" (`Bridge\Admin\DashboardListener`, `DashboardEvent::addAction()`), for the users who can create them; texts `dashboard.actions.adminUser.entitled`, `dashboard.actions.user.entitled` (en/fr).
- Two-factor authentication, with scheb/2fa-bundle: an authenticator application (`totp`) or a code by email (`email`), one
  method by user, enabled once its first code is confirmed. Active only with `SchebTwoFactorBundle` enabled and
  `two_factor` in the firewall. See the README
  - Configuration `austral_security.two_factor`: `methods`, `issuer`, `encryption_key`, `required_roles`,
    `recovery_codes`, `email_code` (`lifetime`, `interval`), `attempts` (`limit`, `interval`)
  - `TwoFactorManager` (`austral.security.two_factor`), provider `austral` of scheb/2fa-bundle (`TwoFactorProvider`),
    recovery codes (`RecoveryCodeManager`)
  - The secret of an application is encrypted (sodium) with `encryption_key`, without fallback on `kernel.secret`; the
    codes by email and the recovery codes are saved as fingerprints; every code is used once
  - 5 codes in 15 minutes by user, all his sessions together
  - Trusted devices for 30 days (`scheb_two_factor.trusted_device.lifetime`), signed with a key made from
    `kernel.secret` (`TrustedDeviceKeyPass`)
  - Events `SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED`, `TWO_FACTOR_ENABLED` and `TWO_FACTOR_DISABLED`
  - Command `austral:security:two-factor`: shows the method of a user, `--reset` removes it
  - Bridge with admin-bundle: action "Remove the two-factor authentication" on the page of another user, for a root user
    (`AbstractUserAdmin::configureTwoFactorAction()`)
- Columns `two_factor_method`, `two_factor_secret`, `two_factor_pending_secret`, `two_factor_enabled_at`,
  `two_factor_recovery_codes`, `two_factor_email_code_hash`, `two_factor_email_code_expires_at`, `two_factor_attempts`,
  `two_factor_attempts_started_at`, `two_factor_totp_step` and `two_factor_version` on the user
- `TwoFactorManager::forgetTrustedDevices()` and, in the module `account`, the box "Forget my trusted devices" (not
  checked by default, only for a user with a two-factor method)
- Dependencies: ext-sodium, lcobucci/jwt, psr/log, scheb/2fa-bundle, scheb/2fa-backup-code,
  scheb/2fa-trusted-device, spomky-labs/otphp, symfony/clock and symfony/event-dispatcher
- Passkeys (WebAuthn), with web-auth/webauthn-lib: a user logs in with a passkey instead of his password, without the
  two-factor code. Active only with the entity `Passkey` in the application and `passkey` in the firewall. See the README
  - Entity `Passkey` (mapped superclass, `PasskeyInterface`, repository, `PasskeyEntityManager`, skeleton), table
    `austral_security_passkey`; optional, needed only by the firewalls with `passkey`
  - Configuration `austral_security.entities.passkey` and `austral_security.passkey` (`relying_party_id`,
    `relying_party_name`)
  - `PasskeyManager` (`austral.security.passkey`): adds, lists and removes the passkeys of a user, gives the options of the
    login. Adding or removing one closes the other sessions and forgets the trusted devices and the "remember me" cookies
  - Authenticator `passkey` of the firewalls (`PasskeyFactory`, `PasskeyAuthenticator`): `check_path`, `login_path`,
    `default_target_path`... as `form_login`
  - `PasskeyPass`: the compilation of the container fails when a firewall has `passkey` without the entity, without a user
    checker, or with "remember me" cookies that do not stop with `trustedTokenVersion`; the firewalls with the same
    `context` are checked too
  - `TwoFactorManager::isPasskeyRequired()`: a role needs the two-factor authentication, the user has a passkey but no method
  - Events `SecurityEvents::PASSKEY_ADDED` and `PASSKEY_REMOVED` (`PasskeyEvent`), exception `InvalidPasskeyException`
  - Command `austral:security:passkey <login>`: shows the passkeys of a user, `--remove` removes them all
  - Bridge with admin-bundle: action "Remove the passkeys" on the page of another user, for a root user
    (`AbstractUserAdmin::configurePasskeyAction()`)
  - Texts `Invalid passkey.` and `Log in with your passkey.` (en/fr, domain `security`)
  - Dependencies: symfony/serializer, web-auth/cose-lib and web-auth/webauthn-lib
- Login of a computer with the passkey of a phone, without Bluetooth: the phone scans a QR code, its user chooses the number
  shown by the computer and unlocks his passkey. Active only with `passkey_phone` in the firewall; no table. See the README,
  "Log in a computer with a phone"
  - `PhoneLoginManager` (`austral.security.phone_login`) and `PhoneLogin`: one login by session, used once, kept in `cache.app`,
    30 logins in 10 minutes by network
  - The phone must be on the network of the computer (same IPv4 address, or same /64 in IPv6); its user can unlock another
    network. Behind a proxy, `framework.trusted_proxies` is needed
  - Authenticator `passkey_phone` of the firewalls (`PhoneLoginFactory`, `PhoneLoginAuthenticator`), with the options of
    `passkey`; `PasskeyPass` checks these firewalls as those with `passkey`
  - Configuration `austral_security.passkey.phone`: `lifetime` (120 seconds by default) and `unlock_network` (true by default)
  - Exceptions `InvalidPhoneLoginException` and `TooManyPhoneLoginsException`
  - Text `The login with the passkey of your phone was not accepted.` (en/fr, domain `security`)
- Passkey added on a phone by a user logged in on a computer, without Bluetooth nor login on the phone: the phone scans a QR code
  and shows a number, the user chooses it on the computer, the phone makes the passkey and the computer saves it. See the README,
  "Add a passkey on a phone from a computer"
  - `PhoneRegistrationManager` (`austral.security.phone_registration`) and `PhoneRegistration`, with the options
    `austral_security.passkey.phone`; exceptions `InvalidPhoneRegistrationException` and `TooManyPhoneRegistrationsException`
  - `PhoneGuard`: the networks, the numbers and the limit by network, shared with `PhoneLoginManager`, which receives it
- Configuration `austral_security`: `entities` (classes of the application), `password_reset.lifetime` and
  `password_reset.request_interval`
- `PasswordResetManager` (`austral.security.password_reset`): reset link with a selector and a verifier (only
  the SHA-256 hash of the verifier is saved), expiry, one use (even by two requests at the same time), one link per
  request interval, no user enumeration; events `SecurityEvents::PASSWORD_RESET_REQUESTED` and `SecurityEvents::PASSWORD_RESET`
- `LoginLinkRequester` (`austral.security.login_link`): login link of a firewall (Symfony `login_link`),
  `isEnabled($firewall)` and `request($firewall, $login, $request)`, event `SecurityEvents::LOGIN_LINK_REQUESTED`;
  the handlers of the firewalls with `login_link` are found by `LoginLinkHandlerPass` (tag
  `security.authenticator.login_linker`), nothing to configure
- Bridge with admin-bundle (`Bridge/Admin`, loaded when `AustralAdminBundle` is enabled): the modules of the
  administrators, users, groups and roles on the admin-bundle 4 API, POST + CSRF actions, the rights of a user
  who is not root restricted (root users hidden, type root, groups and roles he does not have)
- Module `account` of the bridge (`AccountAdmin`): the form of "my account" of admin-bundle (`/me`), with the
  user of the session; every query of the module is restricted to that user, whatever his roles; not in the
  navigation, no create, duplicate, delete nor toggle; fields: name, login, password (the current password
  required to change it), language and theme of the interface (`pages.names.account.*`)
- `RootVoter`: a root user has all the rights
- `UserChecker` (`austral.security.user_checker`): a disabled user cannot log in
- `PasswordUpdater` (`austral.security.password_updater`) and `PasswordListener`: the plain password is hashed
  when the user is saved, then cleared
- Columns `password_reset_selector`, `password_reset_hash`, `password_reset_expires_at` on the user
- `User::isEqualTo()`: the user is logged out when its password changes, when it is disabled or when its
  identifier changes; the session keeps neither the password hash nor the reset token
- `austral:security:user`: option `--admin`, the password is asked (hidden) when `--password` is not given
- README: the `security.yaml` of the application for Symfony 7.4 (provider, user checker, hasher, login link)
- Tests (entities, repositories on SQLite, provider, checker, voter, password, reset, login link, command,
  configuration, container, skeleton)

### Changed

- **BREAKING**: `GroupInterface::getRolesArray()` also has the roles of the parents, `getRoles()` has the own ones only; `GroupInterface` has `getParents()`, `addParent()`, `removeParent()`, `getAllParents()`, `getIsShareable()` and `setIsShareable()`
- **BREAKING**: `GroupAdmin::__construct()` takes `$translator` and `$groupClass`
- **BREAKING**: only the groups with `isShareable` are offered in the rights by object
- **BREAKING** `User::getUserIdentifier()` returns the id of the user, never its username: the session, the "remember me"
  cookies, the login links and the trusted devices of the two-factor authentication identify the user by a value he cannot
  choose. The "remember me" cookies, the login links not used yet and the trusted devices made before the update are
  refused once (the user logs in again, and gives his two-factor code again); the open sessions are kept, also when the
  username changes
- **BREAKING** `UserProvider::loadUserByIdentifier()` looks for the id first, then for the email (case insensitive) or the
  username: an identifier always gives back its own account
- **BREAKING** `UserEntityManagerInterface::retrieveLoginConflict()`: a class that implements the interface adds it
- `austral:security:user`: the username of a new user is trimmed
- **BREAKING** `User::isEqualTo()` compares the roles (type, roles and groups) with those of the login: a user whose roles
  change is logged out at his next request, and gets his new rights when he logs in again. The sessions opened before the
  update are read without error; the users who have roles or groups log in again once
- `LoginListener`: a login after a change of the roles in the same request (`Security::login()`) opens a session with the new
  roles
- **BREAKING** Page of a user in the modules of the users and administrators: a user who is not root no longer changes the
  email, the username nor the password of a user who has a role he does not have. The rule is checked again before the save
  (`AbstractUserAdmin::canChangeLogin()`)
- **BREAKING** Modules of the users and administrators: a user who is not root no longer disables, deletes nor duplicates a
  user who has a role he does not have, nor changes his type, his roles and his groups, even the roles he could give or
  remove. Same rule as the login (`AbstractUserAdmin::canChangeRights()`), for the form, the switch of the list, "delete",
  "duplicate" and "delete all"; the fields and the actions are hidden. The page of the user keeps his other fields
- **BREAKING** Module of the groups: a user who is not root no longer changes the roles of a group that has a role he does not
  have, and no longer deletes nor duplicates it; its name can be changed
- **BREAKING** Module of the roles: a user who is not root no longer deletes a role he does not have
- **BREAKING** `AbstractUserAdmin` listens to `AdminEvents::DUPLICATE` and `TOGGLE`, `GroupAdmin` to `DELETE_BEFORE` and
  `DUPLICATE`, `RoleAdmin` to `DELETE_BEFORE`: a subclass that overrides `getEvents()` keeps the events of the parent
- **BREAKING** `austral:security:user`: an unknown email without `--create` is no longer created silently: a confirmation is
  asked, or the command fails with `--no-interaction`. The email of a new user must be valid, and an empty `--password` is
  refused
- **BREAKING** `austral:security:user --no-interaction` without `--password` fails when it creates a user, or when it changes
  neither the type nor the status of an existing one
- **BREAKING** `LoginLinkRequester`: one link by user and by `password_reset.request_interval` (60 seconds by default), as for
  the password reset, with the cache pool `cache.app`. The constructor takes three optional arguments, `$cache`,
  `$requestInterval` and `$clock`
- Dependency: psr/cache
- `UserChecker` refuses the login with the password or the login link of a user who has a passkey, a role of
  `two_factor.required_roles` and no two-factor method: he logs in with his passkey. `switch_user` and the stateless
  firewalls are not concerned
- `TwoFactorManager::isSetupRequired()` is false for a user who has a passkey
- symfony/security-bundle and symfony/security-http: 7.4.27 at least
- **BREAKING** The column `language` of the user has 20 characters instead of 4 (`fr_FR`, `zh_Hant_TW`): a migration is needed
- **BREAKING** The user has the columns `two_factor_*`: a migration is needed, even without the two-factor authentication
- **BREAKING** `UserInterface` extends `TrustedDeviceInterface` of scheb/2fa-bundle (`getTrustedTokenVersion()`) and has
  `getTwoFactorMethod()`, `getTwoFactorSecret()`, `getTwoFactorPendingSecret()`, `getTwoFactorEnabledAt()` and
  `getTwoFactorRecoveryCodes()`; the base `User` implements them
- **BREAKING** `RootVoter` no longer grants `IS_AUTHENTICATED_*`, `IS_REMEMBERED`, `IS_IMPERSONATOR` and `PUBLIC_ACCESS` to a
  root user: the voters of Symfony answer. It grants nothing between the password and the two-factor code
- **BREAKING** My account (`AccountAdmin`): the current password is required to change the email, as for the password.
  `AccountAdmin::validateCurrentPassword()` takes a third argument, `string $email` (the email before the form).
  The rule is checked again on `AdminEvents::FORM_SAVE_BEFORE`: a subclass of `AccountAdmin` that overrides
  `getEvents()` keeps the events of the parent
- **BREAKING** Page of a user in the modules of the users and administrators: no email, username nor password on his own
  page (they are changed in "my account"). Only a root user changes the email of a user with the method `email`. Both
  rules are checked again before the save (`AbstractUserAdmin::checkLogin()`)
- **BREAKING** `AbstractUserAdmin::requiredText()` and `AccountAdmin::requiredText()` take `array $constraints = []`: a
  subclass that overrides one of them declares this argument
- `AbstractUserAdmin::__construct()` takes four optional arguments, `$urls` (`AdminUrlGenerator`), `$twoFactorEnabled`,
  `$passkeyEnabled` and `$passkeys` (`PasskeyManager`): without them, the actions that remove the two-factor authentication
  and the passkeys are not shown
- The email of a user must be a valid address in the forms of the users, the administrators and "my account"
- `User::isEqualTo()`: when the two-factor method of a user is enabled, replaced or removed, his other sessions are closed.
  The sessions opened before the update are kept
- Admin: `isActive` of a user and `interfaceTheme` of an administrator are `SwitcherField`s of form-bundle instead of `ChoiceField`s with `direction` `vertical` (removed from form-bundle): same choices, colors and rendering
- **BREAKING** The protected helper methods are no longer static: `AbstractUserAdmin::alias()` and `requiredText()`; `AccountAdmin::requiredText()`. A subclass that overrides one of them declares it without `static`.
- Form of the groups (`Bridge/Admin/GroupAdmin`): the roles created on the fly get the name of admin-bundle `RoleTree::name()` (`Security / Users - delete`)
- **BREAKING** Every PHP file is in strict mode (`declare(strict_types=1)`): a scalar of the wrong type given to a method of the bundle (an `int` for a `string`, a numeric string for an `int`…) throws a `TypeError` instead of being converted
- Sources in `src/`, PHP 8.4, Symfony 7.4, Doctrine ORM 3; explicit services (no autowiring), public aliases
  `austral.*` only
- The join column of `austral_security_user_group` is `group_id` (it was `role_id`)
- Passwords use the hasher `auto` of `security.yaml`, without salt; the hash is upgraded at login
  (`UserProvider::upgradePassword()`)
- `UserProvider` loads a user by email, username or id, and refreshes it by id
- The ids are generated with `symfony/uid` (UUID v4)
- `RoleRepository::selectRoles()` / `RoleEntityManager::selectRoles()` return an array indexed by role
- `UserEntityManagerInterface` extends `EntityManagerORMInterface` only
- The skeleton entities are valid PHP files
- `getTypeUser()` returns a string, `setTypeUser()` refuses an unknown type

### Fixed

- "My account": `autocomplete` on the first name, the last name, the username and the email; `current-password` on the current password, no longer `new-password` (WCAG 1.3.5, RGAA 11.13)
- The cropper of the avatar is square (1/1): the attribute of the entity `User` had no ratio, the cropping was free
- The cropper `avatar` uses the picto `austral-picto/user` (was `austral-picto-user`, not found by `Austral:Picto`).
- Security: a user could take as username the email of another account, root included. His identifier in the session was
  then the email of root, and everything that reloads a user by its identifier ("remember me" cookie, login link...) gave
  root. The identifier is the id, and a login gives one account only (see Added and Changed). The
  accounts already in conflict in the database are not changed: see UPGRADE-4.0
- Security: the color of the avatar (`avatarColor`) was written in a `<style>` of the administration without check, any CSS
  could be added. `User::setAvatarColor()` keeps a hexadecimal color only, `getAvatarColor()` gives null for another value
  saved before
- Form of a new administrator: no type was chosen, and saving it raised an error 500. The type of the module (`admin`) is
  chosen when the form opens, and an empty type is refused with a message
- `AbstractUserAdmin::isRoot()` answered yes to an administrator who was giving himself the type root, with a column or a field
  of the application that offers it: the role of the login is checked too
- A right, a group or the type root removed from a user stayed valid in his open sessions
- Page of a user, for a user who is not root: the field of the roles was always empty, and saving the form removed the roles
  given directly to the user. He gives the roles he has; the others are kept, as for the groups
- The container was not built with `two_factor.encryption_key` in an environment variable (configuration of the recipe)
  without `SchebTwoFactorBundle`: `Environment variables "default::AUSTRAL_TWO_FACTOR_KEY" are never used`
- `austral:security:user --no-interaction` without `--password` told that the user was created or updated: the new user had no
  password, and the password of an existing one was not changed
- The errors of the forms of the administration (password, current password, format of a role) are sentences, in French and in English: their translations are also in the domain `validators`, read by the constraints.
- Translations `roles.show` and `roles.status` (actions of the errors of log-bundle), missing in the permissions of a group.
- Passwords hashed as `password@salt`: no user created in 4.x could log in
- `refreshUser()` raised an error for a disabled user (500 error), reloaded by username and threw
  `UnsupportedUserException` for a deleted user
- `UserEntityManagerInterface` extended two incompatible interfaces (fatal error with entity-bundle 4.x)
- `User` implemented `EntityFileBundle\Entity\Interfaces\CropperInterface`, removed from entity-file-bundle
  4.x (fatal error)
- `RoleRepository::selectRoles()` returned an array where a `Collection` was declared
- `retrieveByLogin()` hid the database errors
- The forgotten password token was saved in plain text
- Undeclared dependencies (ramsey/uuid, admin, list, filter and form bundles); `config/bundles.php` read by the
  extension

### Removed

- `MigratePasswordHasher` (`austral.security.hasher.migrate_password`) and the `salt` column
- The `forgot_password_token` column and `get/setForgotPasswordToken()`
- The override of `security.authorization_checker` (`Security\Authorization\AuthorizationChecker`)
- `DoctrineResolveTargetEntityPass` and the parameter `austral.resolve_target_entities.security`: the bundle
  prepends `doctrine.orm.resolve_target_entities`
- `EntityManagerListener` (replaced by `PasswordListener`), `BaseUserEntityRepository`
- `UserInterface::getSalt()` / `setSalt()`, `UserEntityManager::updatePassword()`, `deleteUser()` and
  `setPasswordHasherFactory()`
- Moved to admin-bundle: `UserForm`, `DashboardListener`, `AuthenticatedController`, `routes.yaml` and the
  views (login, layout, avatar)
- `Admin\UserAdmin`, `AdminUserAdmin`, `GroupAdmin`, `RoleAdmin`, `Resources/config/austral_admin.yaml`: moved to
  `Bridge\Admin`
- The skeleton `security.yaml` (`Resources/config/squelette`, then `config/squelette`): the firewall belongs to the application, the
  one of the back office is documented by admin-bundle
- Dependencies: austral/tools-bundle, ramsey/uuid, symfony/framework-bundle

## [3.1.1] - 2022-12-16

- Remove deprecated in compiler doctrine
- Add french translate
- Fix deprecated functions for security compatibility from symfony 5.4

## [3.1.0] - 2022-09-17

- Updated bundles version to 3.1 for use the new Entities Interfaces

## [3.0.0] - 2021-02-10

- Created new repository and new branch in to Github
- Changed the project License to the MIT
- Writing and publish documentation
- Add to Packagist Service for installation with composer

## 2.x and 1.x

These versions were not open source and have no public documentation.

[Unreleased]: https://github.com/austral-project/security-bundle/compare/v3.1.3...4.x
[3.1.1]: https://github.com/austral-project/security-bundle/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/austral-project/security-bundle/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/austral-project/security-bundle/releases/tag/v3.0.0
