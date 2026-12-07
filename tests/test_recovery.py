from backend.app.recovery import recover_interrupted
from backend.app.checkpoints import ios_login_checkpoint

def test_recovery_classes():
 assert recover_interrupted('read_only').action=='retry'
 assert recover_interrupted('non_idempotent_mutation').action=='inspect_state_before_retry'
 assert recover_interrupted('external_effect').requires_human

def test_checkpoint():
 c=ios_login_checkpoint('App');assert c['status']=='waiting';assert 'keychain_metadata' in c['captures']
