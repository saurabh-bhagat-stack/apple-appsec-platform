"""Model providers. The platform is model-agnostic; each provider lists its local models and says whether
runs can execute through it yet. Ollama is fully wired (runs go through engine.OllamaPentester). MLX is
listed (Apple-Silicon local models) but its inference adapter is not wired yet, so runnable=False — the UI
shows this honestly rather than pretending. Add further providers by appending to REGISTRY."""
from __future__ import annotations
import importlib.util, json, os
from urllib.request import urlopen


def _ollama_url() -> str:
    return os.getenv('OLLAMA_URL', 'http://127.0.0.1:11434').rstrip('/')

def _mlx_dir() -> str:
    return os.getenv('MLX_MODELS_DIR', '')


class Provider:
    name = 'base'; label = 'Base'; runnable = False
    def available(self) -> bool: return False
    def list_models(self) -> list[dict]: return []


class OllamaProvider(Provider):
    name = 'ollama'; label = 'Ollama'; runnable = True
    def available(self) -> bool:
        try:
            with urlopen(_ollama_url() + '/api/tags', timeout=2) as r:
                return r.status == 200
        except Exception:
            return False
    def list_models(self) -> list[dict]:
        try:
            with urlopen(_ollama_url() + '/api/tags', timeout=5) as r:
                data = json.load(r)
        except Exception:
            return []
        out = []
        for m in data.get('models', []):
            det = m.get('details') or {}
            out.append({'name': m.get('name'), 'size': m.get('size'),
                        'detail': det.get('parameter_size') or det.get('family')})
        return out


class MLXProvider(Provider):
    name = 'mlx'; label = 'MLX (Apple Silicon)'; runnable = False   # inference adapter not wired yet
    def available(self) -> bool:
        if _mlx_dir() and os.path.isdir(_mlx_dir()):
            return True
        try:
            return importlib.util.find_spec('mlx_lm') is not None
        except Exception:
            return False
    def list_models(self) -> list[dict]:
        d = _mlx_dir()
        if not d or not os.path.isdir(d):
            return []
        return [{'name': n, 'size': None, 'detail': 'local MLX model'}
                for n in sorted(os.listdir(d)) if os.path.isdir(os.path.join(d, n))]


REGISTRY: list[Provider] = [OllamaProvider(), MLXProvider()]

def get(name: str) -> Provider | None:
    return next((p for p in REGISTRY if p.name == name), None)

def list_providers() -> list[dict]:
    return [{'name': p.name, 'label': p.label, 'runnable': p.runnable, 'available': p.available()}
            for p in REGISTRY]
