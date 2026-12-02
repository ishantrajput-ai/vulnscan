"""Deeper website checks: policy strength, CORS reflection, HTTPS redirect, SRI and extra exposure paths."""
import socket
import unittest
from unittest import mock

from scanner import webcheck


def response(status=200, headers=(), body=b'<title>Fixture</title>'):
    return {'status': status, 'reason': 'Fixture', 'headers': list(headers), 'body': body}


def scan(fetch, url='https://example.com'):
    answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]
    with mock.patch.object(socket, 'getaddrinfo', return_value=answer), \
         mock.patch.object(webcheck, 'fetch', side_effect=fetch), \
         mock.patch.object(webcheck, 'tls_info', return_value={'valid': True, 'legacy_status': 'no_issue'}):
        return webcheck.analyze(url, do_dns=False)


def site(page_headers=(), body=b'<title>Fixture</title>', http=None, cors=None, paths=None):
    def fetch(url, *args, headers=None, **kwargs):
        if url == 'http://example.com/':
            if isinstance(http, BaseException):
                raise http
            return http or response(301, [('Location', 'https://example.com/')])
        if url == 'https://example.com':
            if headers and 'Origin' in headers:
                return cors or response(200, page_headers, body)
            return response(200, page_headers, body)
        if paths and url in paths:
            return paths[url]
        return response(404)
    return fetch


def states(w):
    return {c['id']: c['status'] for c in w.checks}


def titles(w):
    return [f.title for f in w.findings]


class PolicyStrength(unittest.TestCase):
    def test_csp_weaknesses(self):
        found = [t for _, t, _ in webcheck.csp_weaknesses("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:")]
        self.assertEqual(found, ["CSP allows 'unsafe-inline' scripts", "CSP allows 'unsafe-eval'", 'CSP script sources are overly broad'])

    def test_csp_nonce_and_strict_dynamic_are_not_flagged(self):
        self.assertEqual(webcheck.csp_weaknesses("script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:; object-src 'none'"), [])
        self.assertEqual(webcheck.csp_weaknesses("default-src 'self'"), [])

    def test_csp_without_script_restriction(self):
        self.assertEqual(webcheck.csp_weaknesses('img-src *')[0][1], 'CSP does not restrict scripts')

    def test_hsts_strength(self):
        self.assertEqual(webcheck.hsts_weaknesses('max-age=31536000; includeSubDomains; preload'), [])
        self.assertEqual(webcheck.hsts_weaknesses('max-age=0')[0][0], 'medium')
        self.assertIn('HSTS max-age shorter than 180 days', [t for _, t, _ in webcheck.hsts_weaknesses('max-age=600')])
        self.assertEqual(webcheck.hsts_weaknesses('includeSubDomains')[0][1], 'HSTS header has no valid max-age')

    def test_policy_checks_are_recorded_on_scan(self):
        w = scan(site([('Strict-Transport-Security', 'max-age=60'), ('Content-Security-Policy', "script-src 'unsafe-eval' 'self'")]))
        self.assertEqual(states(w)['header.hsts-policy'], 'issue')
        self.assertEqual(states(w)['header.csp-policy'], 'issue')
        self.assertIn("CSP allows 'unsafe-eval'", titles(w))

    def test_policy_checks_skip_when_header_absent(self):
        w = scan(site())
        self.assertEqual(states(w)['header.hsts-policy'], 'skipped')
        self.assertEqual(states(w)['header.csp-policy'], 'skipped')


class CorsReflection(unittest.TestCase):
    def test_reflected_origin_with_credentials_is_high(self):
        cors = response(200, [('Access-Control-Allow-Origin', webcheck.CORS_TEST_ORIGIN), ('Access-Control-Allow-Credentials', 'true')])
        w = scan(site(cors=cors))
        item = next(f for f in w.findings if f.check_id == 'header.cors-reflection')
        self.assertEqual((item.severity, item.title), ('high', 'CORS reflects arbitrary origins with credentials'))

    def test_fixed_origin_is_clean(self):
        cors = response(200, [('Access-Control-Allow-Origin', 'https://app.example.com')])
        self.assertEqual(states(scan(site(cors=cors)))['header.cors-reflection'], 'no_issue')


class HttpsRedirect(unittest.TestCase):
    def test_redirect_to_https_is_clean(self):
        self.assertEqual(states(scan(site()))['http.redirect'], 'no_issue')

    def test_plain_http_page_is_an_issue(self):
        w = scan(site(http=response(200)))
        self.assertEqual(states(w)['http.redirect'], 'issue')
        item = next(f for f in w.findings if f.check_id == 'http.redirect')
        self.assertEqual((item.severity, item.title), ('medium', 'HTTP does not redirect to HTTPS'))

    def test_closed_port_80_is_clean_and_timeout_is_unknown(self):
        self.assertEqual(states(scan(site(http=ConnectionRefusedError())))['http.redirect'], 'no_issue')
        self.assertEqual(states(scan(site(http=TimeoutError('slow'))))['http.redirect'], 'failed')

    def test_foreign_redirect_is_not_verified(self):
        w = scan(site(http=response(301, [('Location', 'http://other.example/')])))
        self.assertEqual(states(w)['http.redirect'], 'failed')


class PageContent(unittest.TestCase):
    def test_third_party_scripts_without_integrity(self):
        body = (b'<script src="https://cdn.other.net/a.js"></script><script src="https://static.example.com/b.js"></script>'
                b'<script src="https://cdnjs.cloudflare.com/c.js" integrity="sha384-x" crossorigin></script><script src="/d.js"></script>')
        w = scan(site(body=body))
        check = next(c for c in w.checks if c['id'] == 'content.sri')
        self.assertEqual(check['evidence']['third_party_hosts_without_integrity'], ['cdn.other.net'])

    def test_insecure_form_action(self):
        w = scan(site(body=b'<form action="http://example.com/login" method="post"></form>'))
        self.assertEqual(states(w)['content.form-action'], 'issue')


class ExtraExposure(unittest.TestCase):
    def test_git_config_and_aws_credentials(self):
        paths = {'https://example.com/.git/config': response(body=b'[core]\n\trepositoryformatversion = 0\n'),
                 'https://example.com/.aws/credentials': response(body=b'[default]\naws_secret_access_key = fixture-hidden\n')}
        w = scan(site(paths=paths))
        self.assertEqual(states(w)['exposure./.git/config'], 'issue')
        self.assertEqual(states(w)['exposure./.aws/credentials'], 'issue')
        self.assertNotIn('fixture-hidden', repr([f.evidence for f in w.findings]))

    def test_spa_fallback_page_is_not_a_false_positive(self):
        spa = response(200, [('Content-Type', 'text/html')], b'<!doctype html><title>App</title><div id="root"></div>')
        def fetch(url, *args, **kwargs):
            if url == 'http://example.com/':
                return response(301, [('Location', 'https://example.com/')])
            return spa
        w = scan(fetch)
        exposure = [f for f in w.findings if f.check_id.startswith('exposure.') and f.severity != 'info']
        self.assertEqual(exposure, [])



class RealWorldAccuracy(unittest.TestCase):
    """Regressions from live scans of public scanner-test sites."""

    def test_tomcat_coyote_is_not_apache_httpd_or_version_disclosure(self):
        from scanner import services
        self.assertEqual(services.identify(443, 'HTTP/1.1 200 OK\nServer: Apache-Coyote/1.1', True)[1], 'Apache Tomcat (Coyote)')
        self.assertEqual(services.identify(80, 'HTTP/1.1 200 OK\nServer: Apache', False)[1], 'Apache httpd')
        w = scan(site([('Server', 'Apache-Coyote/1.1')]))
        self.assertEqual(w.techs, [])
        self.assertEqual(states(w)['disclosure.server'], 'no_issue')

    def test_certificate_failure_titles_are_specific(self):
        cases = {'certificate has expired': 'TLS certificate expired',
                 'self-signed certificate': 'TLS certificate is self-signed',
                 "Hostname mismatch, certificate is not valid for 'x'": 'TLS certificate hostname mismatch',
                 'unable to get local issuer certificate': 'TLS certificate chain incomplete or untrusted'}
        for error, title in cases.items():
            answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))]
            with mock.patch.object(socket, 'getaddrinfo', return_value=answer), \
                 mock.patch.object(webcheck, 'fetch', side_effect=site()), \
                 mock.patch.object(webcheck, 'tls_info', return_value={'valid': False, 'error': error, 'legacy_status': 'no_issue'}):
                w = webcheck.analyze('https://example.com', do_dns=False)
            self.assertIn(title, titles(w))

    def test_server_error_origin_skips_exposure_probes(self):
        calls = []
        def fetch(url, *args, **kwargs):
            calls.append(url)
            return response(503, body=b'Service Unavailable')
        w = scan(fetch, url='http://example.com')
        exposure = [c for c in w.checks if c['id'].startswith('exposure.')]
        self.assertTrue(exposure)
        self.assertTrue(all(c['status'] == 'skipped' and '503' in c['error'] for c in exposure))
        self.assertFalse(any('/.env' in u for u in calls))

    def test_slow_homepage_gets_one_longer_attempt(self):
        attempts = []
        def fetch(url, timeout=6.0, *args, **kwargs):
            if url == 'https://example.com':
                attempts.append(timeout)
                if len(attempts) == 1:
                    raise socket.timeout('timed out')
            return site()(url, *args, **kwargs)
        w = scan(fetch)
        self.assertEqual(w.status, 200)
        self.assertEqual(attempts[:2], [6.0, 12.0])


class OfflineCves(unittest.TestCase):
    def test_php_fpm_and_wordpress_ranges(self):
        from scanner.cve import _kb_lookup
        ids = lambda p, v: [x.cve_id for x in _kb_lookup(p, v)]
        self.assertEqual(ids('PHP', '7.3.10'), ['CVE-2019-11043'])
        self.assertEqual(ids('PHP', '7.3.11'), [])
        self.assertEqual(ids('PHP', '7.4.3'), [])
        self.assertEqual(ids('WordPress', '5.8.1'), ['CVE-2022-21661'])
        self.assertEqual(ids('WordPress', '5.8.3'), [])

if __name__ == '__main__':
    unittest.main()
