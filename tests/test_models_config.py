import os, tempfile
os.environ.setdefault('APPLE_APPSEC_DATA', tempfile.mkdtemp())
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app import providers

c = TestClient(app)


def test_providers_lists_ollama_and_mlx():
    provs = c.get('/api/providers').json()['data']
    names = {p['name']: p for p in provs}
    assert 'ollama' in names and 'mlx' in names
    assert names['ollama']['runnable'] is True
    assert names['mlx']['runnable'] is False      # listing only until inference is wired

def test_models_by_provider(monkeypatch):
    class Stub(providers.Provider):
        name='ollama'; label='Ollama'; runnable=True
        def available(self): return True
        def list_models(self): return [{'name': 'qwen3-14b:40k', 'size': 9_000_000_000, 'detail': '14B'}]
    monkeypatch.setattr(providers, 'get', lambda n: Stub() if n == 'ollama' else None)
    d = c.get('/api/models?provider=ollama').json()['data']
    assert d['provider'] == 'ollama' and d['runnable'] and d['available']
    assert d['models'][0]['name'] == 'qwen3-14b:40k'
    assert c.get('/api/models?provider=nope').status_code == 404

def test_config_default_roundtrip():
    r = c.put('/api/config/default-model', json={'provider': 'ollama', 'model': 'my-model:7b'})
    assert r.status_code == 200
    cfg = c.get('/api/config').json()['data']
    assert cfg['default_provider'] == 'ollama' and cfg['default_model'] == 'my-model:7b'

def test_default_model_validation():
    assert c.put('/api/config/default-model', json={'provider': 'bogus', 'model': 'x'}).status_code == 404
    assert c.put('/api/config/default-model', json={'provider': 'ollama', 'model': '  '}).status_code == 400

def test_create_assessment_uses_default_model():
    c.put('/api/config/default-model', json={'provider': 'ollama', 'model': 'defmodel:3b'})
    a = c.post('/api/assessments', json={'name': 'No model given', 'environment': 'uat'}).json()['data']
    assert a['model'] == 'defmodel:3b' and a['provider'] == 'ollama'
    got = c.get(f"/api/assessments/{a['id']}").json()['data']
    assert got['model'] == 'defmodel:3b'

def test_create_assessment_explicit_model_wins():
    a = c.post('/api/assessments', json={'name': 'Explicit', 'environment': 'uat', 'model_name': 'pinned:1b'}).json()['data']
    assert a['model'] == 'pinned:1b'

def test_mlx_provider_no_dir(monkeypatch):
    monkeypatch.delenv('MLX_MODELS_DIR', raising=False)
    assert providers.MLXProvider().list_models() == []
