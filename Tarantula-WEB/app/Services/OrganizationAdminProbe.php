<?php

namespace App\Services;

/**
 * Dica de interface (W2): "este usuário administra a organização?", só para mostrar ou esconder o que o SERVER de
 * qualquer forma recusa a quem não pode (sites, lista de excluídos). O SERVER decide cada operação (DEC-034); o
 * papel local por organização não chega à WEB, então a pergunta é feita à própria API: a lista de vínculos é
 * restrita a administradores (200 = administra; 403, falha ou qualquer outra coisa = não mostrar).
 */
final class OrganizationAdminProbe
{
    public static function isAdministrator(ServerApi $api, string $token, string $organizationId, bool $globalAdministrator): bool
    {
        if ($globalAdministrator) {
            return true;
        }
        try {
            return $api->getOnce($token, '/api/v1/organizations/'.rawurlencode($organizationId).'/memberships?limit=1')->successful();
        } catch (\Throwable) {
            return false;
        }
    }
}
