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

namespace App\Entity\Austral\SecurityBundle;

use Austral\SecurityBundle\Entity\Passkey as BasePasskey;
use Austral\SecurityBundle\Repository\PasskeyRepository;
use Doctrine\ORM\Mapping as ORM;

/**
 * Austral Passkey Entity.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
#[ORM\Table(name: 'austral_security_passkey')]
#[ORM\Entity(repositoryClass: PasskeyRepository::class)]
class Passkey extends BasePasskey
{
}
