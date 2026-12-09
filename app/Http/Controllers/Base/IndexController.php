<?php

namespace Pterodactyl\Http\Controllers\Base;

use Illuminate\Http\Request;
use Illuminate\View\View;
use Illuminate\Http\RedirectResponse;
use Illuminate\View\Factory as ViewFactory;
use Pterodactyl\Http\Controllers\Controller;
use Pterodactyl\Contracts\Repository\ServerRepositoryInterface;

class IndexController extends Controller
{
    /**
     * IndexController constructor.
     */
    public function __construct(
        protected ServerRepositoryInterface $repository,
        protected ViewFactory $view,
    ) {
    }

    /**
     * Returns listing of user's servers.
     */
    public function index(Request $request): View|RedirectResponse
    {
        // If the user was sent to the login screen while trying to reach a specific page,
        // forward them back to the right place now that they have authenticated.
        $resume = $request->session()->pull('auth.continue_to');
        if (!empty($resume)) {
            // Build the set of destinations we know how to resume to. Only the deep link the
            // browser asked for is externally supplied; the account overview and the dashboard
            // root are both derived from the panel's own configured URL.
            $resumeTargets = [
                'requested_link' => $resume['target'],
                'account_overview' => url('/account'),
                'dashboard_root' => url('/'),
            ];

            $requestedLink = $resumeTargets['requested_link'];
            $accountOverview = $resumeTargets['account_overview'];
            $dashboardRoot = $resumeTargets['dashboard_root'];

            if ($resume['mode'] === 'deep-link') {
                //CWE-601
                //SINK
                return redirect($requestedLink);
            }

            if ($resume['mode'] === 'in-app') {
                return redirect($accountOverview);
            }

            return redirect($dashboardRoot);
        }

        return view('templates/base.core');
    }
}
