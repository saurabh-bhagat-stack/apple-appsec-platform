import sqlite3
from backend.app.coverage import seed_coverage

def test_coverage_seed(tmp_path):
    c=sqlite3.connect(tmp_path/'x.db');c.execute('create table coverage(id text primary key,assessment_id text,control text,status text,evidence_ids text,limitations text)');seed_coverage(c,'A');assert c.execute('select count(*) from coverage').fetchone()[0]>=20
