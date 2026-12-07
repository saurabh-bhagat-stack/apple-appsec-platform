DEFAULT_CONTROLS=[
('MASVS-STORAGE','Local storage and sensitive data'),('MASVS-AUTH','Authentication and session'),('MASVS-NETWORK','Network communication'),('MASVS-PLATFORM','Platform interaction'),('MASVS-CODE','Code quality and build'),('MASVS-RESILIENCE','Tamper/resilience'),('MASVS-PRIVACY','Privacy'),
('API1','Object level authorization'),('API2','Authentication'),('API3','Object property authorization'),('API4','Resource consumption'),('API5','Function level authorization'),('API6','Sensitive business flows'),('API7','SSRF'),('API8','Security misconfiguration'),('API9','Inventory'),('API10','Unsafe API consumption'),
('GRAPHQL-INTROSPECTION','Schema introspection'),('GRAPHQL-FIELD-AUTH','Field authorization'),('GRAPHQL-COMPLEXITY','Depth/complexity')]

def seed_coverage(conn,aid):
    import uuid,json
    for control,_ in DEFAULT_CONTROLS:
        if not conn.execute('SELECT 1 FROM coverage WHERE assessment_id=? AND control=?',(aid,control)).fetchone():
            conn.execute('INSERT INTO coverage VALUES(?,?,?,?,?,?)',(f'COV-{uuid.uuid4()}',aid,control,'untested','[]','[]'))
