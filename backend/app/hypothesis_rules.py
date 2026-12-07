from __future__ import annotations

def classify_observation(obs:dict)->dict:
    typ=obs.get('type','UNKNOWN');value=str(obs.get('value',''))
    if typ=='CLIENT_IDENTIFIER' or any(x in value.lower() for x in ('recaptchakey','googlemapsapikey','google_app_id','sentrydsn')):
        return {'status':'unvalidated','class':'CLIENT_IDENTIFIER_RESTRICTION','claim':'Embedded client identifier may have insufficient service/application restrictions','required_evidence':['provider-specific successful unauthorized use or restriction bypass']}
    if typ=='ENDPOINT' and any(x in value.lower() for x in ('uat','stage','staging','sandbox','int-')):
        return {'status':'expected_behavior','class':'ENVIRONMENT_ENDPOINT','claim':'Non-production endpoint exists in non-production build','required_evidence':['unexpected environment crossover or demonstrated impact']}
    if typ=='MACHO_CRYPTID_ZERO' and obs.get('source')=='installed_jailbroken_device':
        return {'status':'rejected','class':'BINARY_ENCRYPTION','claim':'Distributed binary lacks encryption','required_evidence':['original distributed IPA cryptid state']}
    return {'status':'discovered','class':typ,'claim':obs.get('claim') or 'Candidate requires contextual validation','required_evidence':[]}
