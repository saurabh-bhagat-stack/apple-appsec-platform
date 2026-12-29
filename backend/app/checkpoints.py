from __future__ import annotations
import uuid

def make_checkpoint(kind:str,title:str,steps:list[str],captures:list[str],secret_required=False):
 return {'id':f'CHK-{uuid.uuid4()}','kind':kind,'title':title,'steps':steps,'captures':captures,'secret_required':secret_required,'status':'waiting'}

def ios_login_checkpoint(app_name:str):
 return make_checkpoint('ios_ui',f'Authenticate controlled account in {app_name}',[f'Open {app_name}.','Sign in using the controlled UAT account.','Navigate through the sensitive workflow required by the current hypothesis.','Return to the Mission screen and select Continue.'],['filesystem','keychain_metadata','network','logs'],True)

def mac_install_checkpoint(package_name:str):
 return make_checkpoint('macos_install',f'Install controlled package {package_name}',[f'Capture pre-install state.','Install {package_name} in the authorized local test environment.','Do not launch the application yet.','Select Continue.'],['installed_files','persistence','receipts','permissions'])

# A static lead can only be PROVEN with a device/runtime (or analyst) capture; the loop auto-raises one
# of these so the operator knows exactly what evidence closes the hypothesis's reproducible_poc /
# protocol_evidence gates. kind 'ios_runtime'/'macos_runtime' = on-device; 'analyst' = human verification.
_DEVICE_CAPTURE = {
 'ATS_ARBITRARY_LOADS': ('ios_runtime','Confirm cleartext network load at runtime',
   ['Install the build on an authorized device with a MITM proxy trusted.','Exercise the feature that fetches remote data.','Confirm at least one request is sent over cleartext HTTP and is readable/modifiable.'],
   ['network','proxy_log']),
 'INSECURE_LOCAL_STORAGE': ('ios_runtime','Confirm sensitive data readable from app storage',
   ['On an authorized jailbroken device, locate the app data container.','Read the flagged file(s) from storage.','Confirm the sensitive value is present without additional protection (not Data-Protection/Keychain guarded).'],
   ['filesystem']),
 'OVERBROAD_ENTITLEMENT': ('ios_runtime','Confirm shared-keychain item is cross-readable',
   ['Install the build on an authorized device.','From a second app/target in the shared access group, read the keychain item.','Confirm the item is accessible across the wildcard group.'],
   ['keychain_metadata']),
 'DEBUGGABLE_BINARY': ('ios_runtime','Confirm debugger attaches on a non-dev device',
   ['Install the distributed build on a non-development device.','Attempt to attach a debugger (get-task-allow should permit it).','Confirm attachment succeeds.'],
   ['logs']),
 'FILE_SHARING_ENABLED': ('ios_runtime','Confirm Documents exposed via Finder/iTunes',
   ['Connect the authorized device to Finder/iTunes.','Open the app\'s file sharing area.','Confirm sensitive files in Documents are listable/exportable.'],
   ['filesystem']),
 'CUSTOM_URL_SCHEME': ('ios_runtime','Confirm a sensitive action is reachable via the scheme',
   ['On an authorized device, invoke the registered scheme with a crafted payload.','Observe the app handling it.','Confirm a sensitive action executes without origin/user confirmation.'],
   ['logs','screen']),
 'EMBEDDED_SECRET_MATERIAL': ('analyst','Confirm the embedded credential is live and in scope',
   ['Determine the service the credential belongs to.','In an authorized manner, verify whether it is currently valid (do NOT exfiltrate data).','Record validity and the access it grants.'],
   ['analyst_note']),
 'DEV_PROVISIONING_PROFILE': ('analyst','Confirm this is a production distribution',
   ['Determine how this build is distributed to end users.','Confirm it is a public/production release, not an intended internal/ad-hoc build.'],
   ['analyst_note']),
}

def device_capture_for(klass:str):
 """Return (kind, title, steps, captures) describing the human capture that can validate a static lead of
 this class, or None if the class is not one the loop should auto-raise a checkpoint for."""
 spec=_DEVICE_CAPTURE.get(klass)
 if not spec:return None
 kind,title,steps,captures=spec
 return {'kind':kind,'title':title,'steps':list(steps),'captures':list(captures)}
