from backend.app.api_testing import graphql_operations,compare
import httpx

def test_catalog_graphql_ops():
    schema={'data':{'__schema':{'queryType':{'name':'Query'},'types':[{'name':'Query','fields':[{'name':'customer','args':[{'name':'id'}],'type':{'name':'Customer'}}]}]}}}
    r=graphql_operations(schema);assert r.facts['counts']['query']==1;assert r.facts['operations'][0]['name']=='customer'

def test_diff_indicators():
    req=httpx.Request('GET','https://x');a=httpx.Response(200,content=b'ok',request=req);b=httpx.Response(500,content=b'SQL syntax error',request=req)
    d=compare(a,b,1,1);assert d.status_changed;assert 'sql_error' in d.indicators
