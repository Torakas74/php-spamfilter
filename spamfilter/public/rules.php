<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Security\Auth;
use App\Security\Access;
use App\Security\Csrf;
use App\Spam\PatternMatcher;
use App\Support\Audit;
use App\Support\Lang;
use App\Support\Page;
use App\Support\Request;
use App\Support\Template;

Page::requireLogin();

if (Request::isPost()) {
    if (!Csrf::checkRequest()) {
        Request::flash('error', Lang::t('form_expired', 'The form has expired. Please try again.'));
        Request::redirect('rules.php');
    }

    $action = (string) Request::post('action', '');

    if ($action === 'rule_save') {
        $ruleId = Request::postInt('rule_id', 0);
        $kind = (string) Request::post('rule_kind', 'whitelist');
        $pattern = trim((string) Request::post('rule_pattern', ''));
        $field = (string) Request::post('rule_field', 'from_email');
        $scope = (string) Request::post('rule_scope', 'global');
        $mailboxId = Request::postInt('rule_mailbox_id', 0);
        $points = Request::postInt('rule_points', 5);
        $hard = Request::postBool('rule_hard') ? 1 : 0;
        $action = (string) Request::post('rule_action', 'move');

        if ($pattern === '' || !PatternMatcher::isValid($pattern)) {
            Request::flash('error', Lang::t('pattern_invalid', 'The pattern is invalid.'));
        } else {
            $data = [
                'kind'       => in_array($kind, ['whitelist', 'blacklist'], true) ? $kind : 'whitelist',
                'pattern'    => $pattern,
                'field'      => in_array($field, ['from_email', 'from_domain', 'subject', 'body'], true) ? $field : 'from_email',
                'scope'      => $scope,
                'mailbox_id' => $mailboxId,
                'points'     => $points,
                'hard'       => $hard,
                'action'     => in_array($action, ['move', 'delete', 'trial'], true) ? $action : 'move',
            ];

            if (!Access::saveRule($ruleId, $data)) {
                Request::flash('error', Lang::t('u.rule_not_found', 'Rule or mailbox not found.'));
            } else {
                Audit::log($ruleId > 0 ? 'rule.update' : 'rule.create', 'rule', $ruleId > 0 ? (string) $ruleId : $pattern, ['pattern' => $pattern, 'kind' => $kind]);
                Request::flash('ok', $ruleId > 0 ? Lang::t('rule_updated', 'Rule updated.') : Lang::t('rule_created', 'Rule saved.'));
            }
        }
        Request::redirect('rules.php');
    }

    if ($action === 'rule_delete') {
        $ruleId = Request::postInt('rule_id', 0);
        $rule = Access::deleteRule($ruleId);
        if ($rule !== null) {
            Audit::log('rule.delete', 'rule', (string) $ruleId, ['pattern' => $rule['pattern']]);
            Request::flash('ok', Lang::t('rule_deleted', 'Rule deleted.'));
        }
        Request::redirect('rules.php');
    }
}

$rules = Access::rules();
$mailboxes = Access::mailboxes(true);

Page::render(Lang::t('rules', 'Regel-Verwaltung'), Template::render('rules', [
    'rules'     => $rules,
    'mailboxes' => $mailboxes,
    'admin'     => Auth::isAdmin(),
]));
