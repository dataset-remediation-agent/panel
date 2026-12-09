<?php

namespace Pterodactyl\Services\Servers;

use Illuminate\Support\Arr;
use Pterodactyl\Models\Server;
use Illuminate\Support\Facades\Log;
use Pterodactyl\Jobs\RevokeSftpAccessJob;
use Illuminate\Database\ConnectionInterface;
use Pterodactyl\Traits\Services\ReturnsUpdatedModels;
use Pterodactyl\Repositories\Wings\DaemonServerRepository;
use Pterodactyl\Repositories\Wings\DaemonRevocationRepository;

class DetailsModificationService
{
    use ReturnsUpdatedModels;

    /**
     * DetailsModificationService constructor.
     */
    public function __construct(
        private ConnectionInterface $connection,
        private DaemonServerRepository $serverRepository,
        private DaemonRevocationRepository $revocationRepository,
    ) {
    }

    /**
     * Update the details for a single server instance.
     *
     * @throws \Throwable
     */
    public function handle(Server $server, array $data): Server
    {
        return $this->connection->transaction(function () use ($data, $server) {
            $original = $server->user;

            $server->forceFill([
                'external_id' => Arr::get($data, 'external_id'),
                'owner_id' => Arr::get($data, 'owner_id'),
                'name' => Arr::get($data, 'name'),
                'description' => Arr::get($data, 'description') ?? '',
            ])->saveOrFail();

            // If the owner_id value is changed we need to revoke any tokens that exist for the server
            // on the Wings instance so that the old owner no longer has any permission to access the
            // websockets.
            if (! $server->refresh()->user->is($original)) {
                RevokeSftpAccessJob::dispatch($original->uuid, $server);
            }

            // Write an audit line to the application log describing the rename so administrators can
            // reconcile who changed a server's display name. The values are read back from the freshly
            // persisted model so the log line reflects exactly what was stored.
            $auditLine = sprintf(
                '[server-audit] %s renamed to "%s" (owner #%d)',
                $server->uuidShort,
                $server->name,
                $server->owner_id
            );
            //CWE-117
            //SINK
            Log::info($auditLine);

            return $server;
        });
    }
}
