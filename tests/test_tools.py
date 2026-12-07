from backend.app.tool_registry import catalog
from backend.app.main import app
from fastapi.testclient import TestClient

def test_catalog():
    names={x['name'] for x in catalog()};assert {'safe_extract','macho_analyze','graphql_introspection','mac_pkg_expand'} <= names

def test_tools_endpoint(): assert TestClient(app).get('/api/tools').status_code==200
