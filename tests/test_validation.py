from backend.app.validation import evaluate_hypothesis

def test_needs_work_without_impact():
    st,g=evaluate_hypothesis({'facts':{'reproduction':'x'}},[{'id':'EV'}],True)
    assert st=='needs_work';assert len(g)==6

def test_validated_all_gates():
    f={'reproduction':'x','confirmed_impact':'x','realistic_attacker_path':'x','client_reproducible':True}
    st,_=evaluate_hypothesis({'facts':f},[{'id':'EV'}],True);assert st=='validated'
