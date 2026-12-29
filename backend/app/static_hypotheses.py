"""Derive CANDIDATE hypotheses and coverage touches from static-analysis facts.

These are leads, never findings: every hypothesis is emitted with status 'discovered'
and a `required_evidence` list describing what runtime/behavioral proof the 6 validation
gates still need. Nothing here is marked 'validated', so `correlate_hypotheses` will not
turn a static candidate into a finding until an agent or human attaches reproduction and
impact evidence. Coverage controls the analysis touched move off 'untested' so the
Coverage view reflects what was actually examined.
"""
from __future__ import annotations
from typing import Any

# hypothesis class -> (MASVS/API coverage control, provisional candidate severity)
CLASS_COVERAGE = {
    'ATS_ARBITRARY_LOADS':      ('MASVS-NETWORK', 'medium'),
    'ATS_INSECURE_EXCEPTION':   ('MASVS-NETWORK', 'low'),
    'ATS_WEBCONTENT_LOADS':     ('MASVS-NETWORK', 'low'),
    'ATS_MEDIA_LOADS':          ('MASVS-NETWORK', 'low'),
    'ATS_LOCAL_NETWORKING':     ('MASVS-NETWORK', 'low'),
    'ATS_TLS_DOWNGRADE':        ('MASVS-NETWORK', 'medium'),
    'INSECURE_UPDATE_MECHANISM': ('MASVS-RESILIENCE', 'medium'),
    'INSECURE_INSTALLER_SCRIPT': ('MASVS-PLATFORM', 'low'),
    'PERSISTENCE_MECHANISM':    ('MASVS-PLATFORM', 'low'),
    'INSECURE_LOCAL_STORAGE':   ('MASVS-STORAGE', 'low'),
    'WEAK_FILE_PERMISSIONS':    ('MASVS-PLATFORM', 'low'),
    'CUSTOM_URL_SCHEME':        ('MASVS-PLATFORM', 'low'),
    'OVERBROAD_ENTITLEMENT':    ('MASVS-PLATFORM', 'medium'),
    'DEBUGGABLE_BINARY':        ('MASVS-RESILIENCE', 'low'),
    'EMBEDDED_SECRET_MATERIAL': ('MASVS-CODE', 'medium'),
    'DEV_PROVISIONING_PROFILE': ('MASVS-RESILIENCE', 'low'),
    'FILE_SHARING_ENABLED':     ('MASVS-STORAGE', 'low'),
}


def _coverage_for(klass: str) -> tuple[str, str]:
    return CLASS_COVERAGE.get(klass, ('MASVS-CODE', 'low'))


def derive(results: dict[str, Any]) -> tuple[list[dict], list[dict]]:
    """results: name -> (evidence_id, ToolResult). Returns (candidate_hypotheses, coverage_touches)."""
    hyps: list[dict] = []
    touches: list[dict] = []

    def hypo(klass, claim, eid, required, observation):
        control, sev = _coverage_for(klass)
        hyps.append({'class': klass, 'claim': claim, 'status': 'discovered', 'severity': sev,
                     'evidence_ids': [eid] if eid else [],
                     'facts': {'required_evidence': required, 'observation': observation, 'source': 'static_analysis'}})
        touches.append({'control': control, 'status': 'in_progress', 'evidence_ids': [eid] if eid else [],
                        'limitations': 'Static candidate requires runtime/behavioral validation.'})

    def touch(control, eid, limitation, status='reviewed'):
        touches.append({'control': control, 'status': status, 'evidence_ids': [eid] if eid else [], 'limitations': limitation})

    for name, (eid, res) in results.items():
        f = getattr(res, 'facts', None) or {}
        base = name.split(':')[0]
        if base == 'ios_info_plist':
            ats = f.get('ats') if isinstance(f.get('ats'), dict) else {}
            if ats.get('NSAllowsArbitraryLoads') is True:
                hypo('ATS_ARBITRARY_LOADS', 'App Transport Security allows arbitrary (cleartext) loads', eid,
                     ['runtime capture of a cleartext HTTP request made by the app'], {'NSAllowsArbitraryLoads': True})
            if ats.get('NSAllowsArbitraryLoadsInWebContent') is True:
                hypo('ATS_WEBCONTENT_LOADS', 'ATS allows arbitrary loads in web content (WKWebView)', eid,
                     ['confirm a WebView loads attacker-influenced cleartext content at runtime'], {'NSAllowsArbitraryLoadsInWebContent': True})
            if ats.get('NSAllowsArbitraryLoadsForMedia') is True:
                hypo('ATS_MEDIA_LOADS', 'ATS allows arbitrary loads for media (AV Foundation)', eid,
                     ['confirm media is fetched over cleartext at runtime'], {'NSAllowsArbitraryLoadsForMedia': True})
            if ats.get('NSAllowsLocalNetworking') is True:
                hypo('ATS_LOCAL_NETWORKING', 'ATS permits insecure local networking', eid,
                     ['confirm cleartext traffic to a local/LAN host at runtime'], {'NSAllowsLocalNetworking': True})
            for dom, cfg in (ats.get('NSExceptionDomains') or {}).items():
                if not isinstance(cfg, dict):
                    continue
                if cfg.get('NSExceptionAllowsInsecureHTTPLoads') is True or cfg.get('NSThirdPartyExceptionAllowsInsecureHTTPLoads') is True:
                    hypo('ATS_INSECURE_EXCEPTION', f'ATS exception domain {dom} permits insecure HTTP loads', eid,
                         ['confirm the domain is reachable over cleartext at runtime'], {'domain': dom})
                tls = cfg.get('NSExceptionMinimumTLSVersion') or cfg.get('NSThirdPartyExceptionMinimumTLSVersion')
                if tls in ('TLSv1.0', 'TLSv1.1'):
                    hypo('ATS_TLS_DOWNGRADE', f'ATS exception domain {dom} lowers the minimum TLS version to {tls}', eid,
                         ['confirm the domain negotiates the downgraded TLS version at runtime'], {'domain': dom, 'minimum_tls': tls})
            schemes = [s for ut in (f.get('url_types') or []) if isinstance(ut, dict)
                       for s in (ut.get('CFBundleURLSchemes') or [])]
            if schemes:
                hypo('CUSTOM_URL_SCHEME', f'App registers custom URL scheme(s): {", ".join(map(str, schemes[:8]))}', eid,
                     ['confirm a sensitive action is reachable via the scheme without origin/user confirmation'], {'schemes': schemes})
            if f.get('file_sharing_enabled') is True:
                hypo('FILE_SHARING_ENABLED', 'UIFileSharingEnabled exposes the app Documents directory over iTunes/Finder', eid,
                     ['confirm sensitive files are readable/writable via file sharing'], {'UIFileSharingEnabled': True})
        elif base == 'provisioning':
            for item in (f.get('items') or []):
                if item.get('get_task_allow') is True:
                    hypo('DEBUGGABLE_BINARY', f"Provisioning profile {item.get('path')} sets get-task-allow (debuggable)", eid,
                         ['confirm the distributed build attaches to a debugger on a non-development device'], {'path': item.get('path')})
                if item.get('provisions_all_devices') is not True and item.get('provisioned_device_count'):
                    hypo('DEV_PROVISIONING_PROFILE', f"Development/ad-hoc provisioning profile shipped ({item.get('provisioned_device_count')} provisioned devices)", eid,
                         ['confirm this is a production distribution, not an intended internal build'], {'path': item.get('path'), 'provisioned_devices': item.get('provisioned_device_count')})
                kag = item.get('keychain_access_groups')
                if any('*' in str(g) for g in (kag if isinstance(kag, list) else [kag] if kag else [])):
                    hypo('OVERBROAD_ENTITLEMENT', f"Wildcard keychain-access-groups in provisioning profile {item.get('path')}", eid,
                         ['confirm another app/group can read the shared keychain items'], {'path': item.get('path'), 'keychain_access_groups': kag})
        elif base == 'updaters':
            feed = f.get('feed_url')
            if feed and str(feed).lower().startswith('http://'):
                hypo('INSECURE_UPDATE_MECHANISM', f'Updater feed is served over cleartext HTTP: {feed}', eid,
                     ['demonstrate a tampered or downgraded update is accepted'], {'feed_url': feed})
            elif feed and not f.get('sparkle_public_key_present'):
                hypo('INSECURE_UPDATE_MECHANISM', 'Updater configured without a Sparkle signing key (SUPublicEDKey/DSAKey absent)', eid,
                     ['demonstrate an unsigned update is accepted'], {'feed_url': feed, 'signing_key': False})
        elif base == 'installer_scripts':
            for item in (f.get('items') or [])[:10]:
                risky = [h for h in (item.get('hits') or []) if h in ('network_download', 'sudo_or_root', 'unsafe_tmp')]
                if risky:
                    hypo('INSECURE_INSTALLER_SCRIPT', f"Installer script {item.get('path')} performs {', '.join(risky)}", eid,
                         ['a writable component in the privileged install chain plus a demonstrated behavioral effect'],
                         {'path': item.get('path'), 'hits': item.get('hits')})
        elif base == 'launch_plists':
            for item in (f.get('items') or []):
                if item.get('run_at_load') or item.get('keep_alive'):
                    hypo('PERSISTENCE_MECHANISM', f"Persistent launch item {item.get('label')} ({item.get('plist')})", eid,
                         ['a writable target executable or an argument-injection path'],
                         {'label': item.get('label'), 'executable': item.get('executable')})
        elif base == 'local_storage':
            for item in (f.get('files') or [])[:10]:
                hypo('INSECURE_LOCAL_STORAGE', f"Local file {item.get('path')} matches sensitive keywords: {', '.join(item.get('keywords') or [])}", eid,
                     ['confirm a plaintext sensitive value and a weak data-protection class'],
                     {'path': item.get('path'), 'keywords': item.get('keywords')})
        elif base == 'writable_paths':
            n = f.get('writable_candidates') or 0
            if n:
                hypo('WEAK_FILE_PERMISSIONS', f'{n} world/group-writable path(s) detected in the artifact tree', eid,
                     ['confirm a security-relevant file is attacker-writable and consumed with privilege'], {'count': n})
        elif base == 'privacy_manifest':
            if f.get('tracking'):
                touch('MASVS-PRIVACY', eid, 'Privacy manifest declares tracking; declared behavior, not a finding by itself.')
        elif base == 'hermes':
            if f.get('hermes_indicators'):
                touch('MASVS-CODE', eid, 'React Native Hermes bytecode present; source-level review needs a matching hbcdump toolchain.', 'in_progress')
        elif base == 'sqlite_inventory':
            if f.get('databases'):
                touch('MASVS-STORAGE', eid, 'Application SQLite databases present; inspect for unprotected sensitive data.', 'in_progress')
        elif base == 'entitlements':
            for item in (f.get('items') or []):
                ent = item.get('entitlements') or {}
                kag = ent.get('keychain-access-groups')
                if any('*' in str(g) for g in (kag if isinstance(kag, list) else [kag] if kag else [])):
                    hypo('OVERBROAD_ENTITLEMENT', f"Wildcard keychain-access-groups in {item.get('path')}", eid,
                         ['confirm another app/group can read the shared keychain items'], {'path': item.get('path'), 'keychain_access_groups': kag})
                ad = ent.get('com.apple.developer.associated-domains')
                if any('*' in str(d) for d in (ad if isinstance(ad, list) else [ad] if ad else [])):
                    hypo('OVERBROAD_ENTITLEMENT', f"Wildcard associated-domains in {item.get('path')}", eid,
                         ['confirm universal-link/credential handling accepts an attacker-controlled domain'], {'path': item.get('path'), 'associated_domains': ad})
                if ent.get('get-task-allow') is True:
                    hypo('DEBUGGABLE_BINARY', f"get-task-allow enabled in {item.get('path')} (debuggable build)", eid,
                         ['confirm the distributed build attaches to a debugger on a non-development device'], {'path': item.get('path')})
        elif base == 'embedded_secrets':
            for item in (f.get('items') or [])[:20]:
                hypo('EMBEDDED_SECRET_MATERIAL', f"High-signal secret material in {item.get('path')}: {', '.join(item.get('kinds') or [])}", eid,
                     ['confirm the key/secret is live (not a test or public value) and grants unauthorized access'], {'path': item.get('path'), 'kinds': item.get('kinds')})
        elif base == 'mac_persistence':
            if f.get('persistence_items'):
                touch('MASVS-PLATFORM', eid, 'macOS LaunchAgents/Daemons/LoginItems present; validate a writable target or argument-injection path before finding.', 'in_progress')
        elif base == 'usage_descriptions':
            if f.get('count'):
                touch('MASVS-PRIVACY', eid, 'Declared permission usage strings present; declared behavior, not a finding without tested data flow.')
    return hyps, touches
