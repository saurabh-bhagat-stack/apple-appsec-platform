from __future__ import annotations
import uuid

def make_checkpoint(kind:str,title:str,steps:list[str],captures:list[str],secret_required=False):
 return {'id':f'CHK-{uuid.uuid4()}','kind':kind,'title':title,'steps':steps,'captures':captures,'secret_required':secret_required,'status':'waiting'}

def ios_login_checkpoint(app_name:str):
 return make_checkpoint('ios_ui',f'Authenticate controlled account in {app_name}',[f'Open {app_name}.','Sign in using the controlled UAT account.','Navigate through the sensitive workflow required by the current hypothesis.','Return to the Mission screen and select Continue.'],['filesystem','keychain_metadata','network','logs'],True)

def mac_install_checkpoint(package_name:str):
 return make_checkpoint('macos_install',f'Install controlled package {package_name}',[f'Capture pre-install state.','Install {package_name} in the authorized local test environment.','Do not launch the application yet.','Select Continue.'],['installed_files','persistence','receipts','permissions'])
