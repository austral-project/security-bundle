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

use Austral\SecurityBundle\Entity\ObjectRight as BaseObjectRight;
use Austral\SecurityBundle\Repository\ObjectRightRepository;
use Doctrine\ORM\Mapping as ORM;

/**
 * Austral Object Right Entity.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
#[ORM\Table(name: 'austral_security_object_right')]
#[ORM\UniqueConstraint(name: 'austral_security_object_right_object', columns: ['object_class', 'object_id'])]
#[ORM\Entity(repositoryClass: ObjectRightRepository::class)]
class ObjectRight extends BaseObjectRight
{
}
