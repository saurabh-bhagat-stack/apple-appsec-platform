from backend.app.graph_runtime import GraphState,next_phase
from backend.app.budgets import Budget,Usage,check

def test_graph_path():
    s=GraphState('A','R');
    for e in ['planned','oriented','hypothesis_ready','action_ready','tool_started','evidence_ready','reasoned','continue']:
        s=next_phase(s,e)
    assert s.phase=='ORIENT';assert s.loop_iteration==8

def test_budget_exhaustion():
    u=Usage(model_failures=5);assert check(Budget(),u)
