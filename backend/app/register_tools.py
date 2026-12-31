"""The built-in tool catalog, in one place.

`register_all(mcp_resolver)` populates the global tool registry with every built-in analyzer,
device, network and research tool, plus the gated `mcp_call` bridge. It imports each tool's
implementation straight from its leaf module, so this file — not main.py — is where the catalog is
declared and where a new tool is added. main calls it once at startup, passing the MCP resolver
(which still lives in main because it reads the server registry + vault).
"""
from __future__ import annotations
import functools
from backend.app.tool_registry import ToolDefinition, register
from backend.app import mcp_bridge
from backend.app.engine import safe_extract_zip, parse_plists, extract_strings, macho_analyze, graphql_introspection
from backend.app.apple_tools import mac_pkg_expand, mac_dmg_inventory, device_ssh_profile
from backend.app.research import web_search as _web_search_fn
from backend.app.hermes import detect_hbc, find_hbcdump
from backend.app.device import locate_ios_containers, filesystem_snapshot, compare_manifests, read_storage_item, storage_inventory
from backend.app.macos import persistence_graph, permission_inventory
from backend.app.ios_dynamic import frida_enumerate_apps, frida_run_script, frida_recipe
from backend.app.keychain import inspect_snapshot
from backend.app.api_testing import parameter_probe, graphql_operations
from backend.app.snapshots import snapshot_tree, diff_snapshots
from backend.app.importers import import_har, import_postman, import_openapi
from backend.app.tls_cors import cors_check, tls_certificate
from backend.app.provider_checks import google_maps_geocode_key, firebase_auth_config
from backend.app.package_analysis import installer_script_scan, launch_plist_graph
from backend.app.privacy import privacy_manifest, usage_descriptions
from backend.app.update_analysis import detect_updaters
from backend.app.entitlements import entitlements_scan
from backend.app.secret_scan import secret_material_scan
from backend.app.provisioning import provisioning_profile
from backend.app.local_checks import scan_text_storage, sqlite_inventory


def register_all(mcp_resolver):
    """Register every built-in tool. `mcp_resolver` is main's `_mcp_resolve` (name/id -> url/token)."""
    # --- static / artifact analysis ---
    register(ToolDefinition('safe_extract','1.0','Safely extract ZIP/IPA archives'),safe_extract_zip)
    register(ToolDefinition('plist_parse','1.0','Parse plist inventory'),parse_plists)
    register(ToolDefinition('strings_extract','1.0','Extract endpoints and security candidates'),extract_strings)
    register(ToolDefinition('web_search','1.0','Research an identifier (library/SDK/key-type/entitlement/technique/CVE) on the web to resolve a candidate. Identifier-only: pass typed_arguments.query as a generic name or question; NEVER pass key values, app strings, secrets, URLs, hosts or bundle ids (they are refused). Use it to close a knowledge-gap candidate instead of a human checkpoint.',True,False,'research','read_only',20),_web_search_fn)
    register(ToolDefinition('macho_analyze','1.0','Analyze Mach-O files'),macho_analyze)
    register(ToolDefinition('graphql_introspection','1.0','Run GraphQL introspection',True,True),graphql_introspection)
    register(ToolDefinition('mac_pkg_expand','1.0','Expand macOS package'),mac_pkg_expand)
    register(ToolDefinition('mac_dmg_inventory','1.0','Mount and inventory DMG'),mac_dmg_inventory)
    register(ToolDefinition('ios_ssh_profile','1.0','Discover jailbroken iOS SSH profile',False,False,'device_mobile'),device_ssh_profile)
    # --- hermes bytecode toolchain ---
    register(ToolDefinition('hermes_detect','1.0','Detect Hermes/HBC bundle'),detect_hbc)
    register(ToolDefinition('hermes_find_toolchain','1.0','Find cached hbcdump toolchain'),find_hbcdump)
    # --- device (frida / on-device) ---
    register(ToolDefinition('frida_enumerate_apps','1.0','List installed apps via Frida (device)',False,False,'device_mobile','read_only'),frida_enumerate_apps)
    register(ToolDefinition('frida_run_script','1.0','Run an instrumentation script via Frida (device)',False,False,'device_mobile','non_idempotent_mutation'),frida_run_script)
    register(ToolDefinition('frida_recipe','1.0','Run a baseline Frida recipe: keychain_dump/nsuserdefaults_dump/ssl_unpin/jb_bypass',False,False,'device_mobile','non_idempotent_mutation'),frida_recipe)
    register(ToolDefinition('ios_locate_containers','1.0','Locate iOS containers',False,False,'device_mobile'),locate_ios_containers)
    register(ToolDefinition('ios_filesystem_snapshot','1.0','Capture iOS filesystem manifest',False,False,'device_mobile'),filesystem_snapshot)
    register(ToolDefinition('ios_storage_inventory','1.0','Enumerate the app Data container and scan readable files for sensitive data (device)',False,False,'device_mobile','read_only'),storage_inventory)
    register(ToolDefinition('ios_read_storage_item','1.0','Read one file from the app Data container and scan it for sensitive data (device)',False,False,'device_mobile','read_only'),read_storage_item)
    register(ToolDefinition('snapshot_compare','1.0','Compare state manifests'),compare_manifests)
    register(ToolDefinition('mac_persistence_graph','1.0','Analyze macOS persistence graph'),persistence_graph)
    register(ToolDefinition('mac_permission_inventory','1.0','Inventory writable macOS paths'),permission_inventory)
    register(ToolDefinition('keychain_inspect_snapshot','1.0','Inspect copied Keychain DB/WAL/SHM metadata'),inspect_snapshot)
    # --- gated MCP bridge (privilege 'mcp'); resolver reads the server registry + vault in main ---
    register(ToolDefinition('mcp_call','1.0','Invoke a tool on a registered MCP server (e.g. Burp scan/send/proxy-history)',False,False,'mcp','non_idempotent_mutation'),
             functools.partial(mcp_bridge.mcp_call,resolver=mcp_resolver))
    # --- network / API testing ---
    register(ToolDefinition('http_parameter_probe','1.0','Run bounded parameter payload probes',True,True,side_effect_class='read_only'),parameter_probe)
    register(ToolDefinition('graphql_operation_catalog','1.0','Catalog GraphQL operations from schema'),graphql_operations)
    register(ToolDefinition('snapshot_tree','1.0','Capture local filesystem snapshot'),snapshot_tree)
    register(ToolDefinition('snapshot_diff','1.0','Compare local filesystem snapshots'),diff_snapshots)
    register(ToolDefinition('import_har','1.0','Import HAR request inventory'),import_har)
    register(ToolDefinition('import_postman','1.0','Import Postman collection'),import_postman)
    register(ToolDefinition('import_openapi','1.0','Import OpenAPI schema'),import_openapi)
    register(ToolDefinition('cors_check','1.0','Run CORS preflight check',True,True),cors_check)
    register(ToolDefinition('tls_certificate','1.0','Inspect TLS certificate',True,True),tls_certificate)
    register(ToolDefinition('google_maps_key_check','1.0','Validate tested Google Maps API key behavior',True,True),google_maps_geocode_key)
    register(ToolDefinition('firebase_auth_config_check','1.0','Validate tested Firebase Identity Toolkit configuration',True,True),firebase_auth_config)
    # --- macOS package / privacy / update / entitlements / secrets / provisioning / local storage ---
    register(ToolDefinition('mac_installer_script_scan','1.0','Analyze installer scripts'),installer_script_scan)
    register(ToolDefinition('mac_launch_plist_graph','1.0','Build launch persistence graph'),launch_plist_graph)
    register(ToolDefinition('privacy_manifest','1.0','Parse Apple privacy manifest'),privacy_manifest)
    register(ToolDefinition('usage_descriptions','1.0','Map usage descriptions'),usage_descriptions)
    register(ToolDefinition('mac_update_detect','1.0','Detect updater mechanisms'),detect_updaters)
    register(ToolDefinition('entitlements_scan','1.0','Scan .entitlements for over-broad grants'),entitlements_scan)
    register(ToolDefinition('embedded_secret_scan','1.0','Scan the tree for high-signal secret material'),secret_material_scan)
    register(ToolDefinition('provisioning_profile','1.0','Parse embedded.mobileprovision metadata'),provisioning_profile)
    register(ToolDefinition('storage_candidate_scan','1.0','Find local sensitive-storage candidates'),scan_text_storage)
    register(ToolDefinition('sqlite_inventory','1.0','Inventory application SQLite databases'),sqlite_inventory)
