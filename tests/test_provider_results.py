from backend.app.recovery import recover_interrupted

def test_unknown_mutation_not_retried(): assert recover_interrupted('non_idempotent_mutation').action!='retry'
