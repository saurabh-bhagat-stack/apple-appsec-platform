import plistlib
from backend.app.package_analysis import installer_script_scan,launch_plist_graph
from backend.app.privacy import privacy_manifest,usage_descriptions
from backend.app.update_analysis import detect_updaters

def test_installer_scan(tmp_path):
 p=tmp_path/'Scripts/postinstall';p.parent.mkdir();p.write_text('#!/bin/sh\ncurl https://x -o /tmp/x\nlaunchctl load x');r=installer_script_scan(tmp_path,tmp_path/'o.json');assert r.facts['script_candidates']==1

def test_launch_graph(tmp_path):
 p=tmp_path/'Library/LaunchDaemons/x.plist';p.parent.mkdir(parents=True);p.write_bytes(plistlib.dumps({'Label':'x','ProgramArguments':['/bin/x'],'RunAtLoad':True}));assert launch_plist_graph(tmp_path,tmp_path/'o.json').facts['persistence_items']==1

def test_privacy(tmp_path):
 p=tmp_path/'PrivacyInfo.xcprivacy';p.write_bytes(plistlib.dumps({'NSPrivacyTracking':False,'NSPrivacyCollectedDataTypes':[]}));assert privacy_manifest(p).facts['tracking'] is False
 i=tmp_path/'Info.plist';i.write_bytes(plistlib.dumps({'NSCameraUsageDescription':'camera'}));assert usage_descriptions(i).facts['count']==1

def test_updater(tmp_path):
 app=tmp_path/'A.app';(app/'Contents').mkdir(parents=True);(app/'Contents/Info.plist').write_bytes(plistlib.dumps({'SUFeedURL':'https://updates.test/feed.xml','SUPublicEDKey':'abc'}));assert detect_updaters(app,tmp_path/'u.json').facts['sparkle_public_key_present']
