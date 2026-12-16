"""Offline unit tests for portable privacy_policy (redaction, rules, fixture validation)."""
from __future__ import annotations

import unittest

from ops import feature_guard
from server import privacy_policy as policy


class TestPrivacyPolicy(unittest.TestCase):
    def test_proactive_fixtures_keep_protected_baseline_read_only(self):
        for code in policy.RSI_ALLOWED_ISSUE_CODES:
            with self.subTest(code=code):
                text, meta = policy.render_auto_feature_request('R-001', code)
                self.assertIn('[QualityReview R-001', text)
                self.assertNotIn('tests/test_pa150_proactive_capability.py', meta['permitted_paths'])

    def test_stage1_rules_and_unknown_non_actionable(self):
        v_ok = policy.evaluate_stage1({'outcome_status': 'healthy', 'source_truncated': True})
        self.assertFalse(v_ok['actionable'])
        self.assertTrue(v_ok['needs_stage2'])

        v_unk = policy.evaluate_stage1({'outcome_status': 'unknown', 'bridge_outcome_code': 'unknown_after_send'})
        self.assertFalse(v_unk['actionable'])
        self.assertFalse(v_unk['needs_stage2'])

        self.assertEqual(
            policy.evaluate_stage1({'outcome_status': 'timeout', 'error_kind': 'provider_timeout'})['issue_code'],
            'model_timeout_retry',
        )
        self.assertEqual(
            policy.evaluate_stage1({'outcome_status': 'empty_reply', 'empty_reply': True})['issue_code'],
            'empty_model_reply',
        )
        self.assertEqual(
            policy.evaluate_stage1({'outcome_status': 'truncated_output', 'output_truncated': True})['issue_code'],
            'output_truncated_incomplete',
        )
        self.assertEqual(
            policy.evaluate_stage1({'outcome_status': 'error', 'error_stage': 'auth', 'error_kind': 'provider_error'})['issue_code'],
            'protected_infra_error',
        )

    def test_stage2_redaction_untrusted_skip_and_strict_verdict_parsing(self):
        self.assertIsNone(policy.build_stage2_abstract({
            'outcome_status': 'healthy', 'has_untrusted_material': True,
            'user_preview': 'normal text', 'reply_preview': 'normal reply',
        }))
        self.assertIsNone(policy.build_stage2_abstract({
            'outcome_status': 'healthy', 'has_untrusted_material': False,
            'user_preview': 'my api_key=' + 'sk-' + 'synthetic0000000000000000', 'reply_preview': 'ok reply here',
        }))
        ab = policy.build_stage2_abstract({
            'outcome_status': 'healthy', 'has_untrusted_material': False,
            'user_preview': '帮我把这份工作计划精简成三条要点',
            'reply_preview': '好的，以下是三条核心工作计划要点。',
        })
        self.assertIsNotNone(ab)
        self.assertIn('intent_summary', ab)

        self.assertFalse(policy.parse_stage2_verdict({
            'score': 1, 'actionable': True, 'issue_code': 'not_in_catalog', 'confidence': 0.99,
        })['actionable'])
        self.assertFalse(policy.parse_stage2_verdict({
            'score': 4, 'actionable': True, 'issue_code': 'reply_quality_poor_clarity', 'confidence': 0.99,
        })['actionable'])
        v = policy.parse_stage2_verdict({
            'score': 2, 'actionable': True, 'issue_code': 'reply_quality_poor_clarity', 'confidence': 0.88,
        })
        self.assertTrue(v['actionable'])
        self.assertEqual(v['issue_code'], 'reply_quality_poor_clarity')

    def test_fixture_guard_validation_repo_url_pinning_and_synthetic_templates(self):
        ok_prot, _, _ = policy.validate_fixture_paths('protected_infra_error')
        self.assertFalse(ok_prot)

        ok_to, paths, err = policy.validate_fixture_paths('model_timeout_retry')
        self.assertTrue(ok_to, err)
        self.assertTrue(all(feature_guard.is_path_allowed(p)[0] for p in paths))

        allowed_self, _ = feature_guard.is_path_allowed('server/privacy_policy.py')
        self.assertFalse(allowed_self)

        ok_url, _ = policy.validate_repo_pr_url(
            'https://github.com/example-org/open-personal-agent/pull/12', 12,
            expected_repo='example-org/open-personal-agent',
        )
        self.assertTrue(ok_url)
        bad_url, _ = policy.validate_repo_pr_url(
            'https://github.com/evil-org/fork/pull/12', 12,
            expected_repo='example-org/open-personal-agent',
        )
        self.assertFalse(bad_url)

        req_text, meta = policy.render_auto_feature_request('R-001', 'model_timeout_retry')
        self.assertIn('R-001', req_text)
        self.assertEqual(meta['fixture_id'], 'fx-model-timeout-v1')
        pr_meta = policy.render_auto_pr_metadata(
            'F-001', 'R-001', 'model_timeout_retry',
            changed_files=['server/agent.py'],
        )
        self.assertIn('fix(f-001):', pr_meta['commit_title'])
        self.assertIn('model_timeout_retry', pr_meta['pr_body'])


if __name__ == '__main__':
    unittest.main()
