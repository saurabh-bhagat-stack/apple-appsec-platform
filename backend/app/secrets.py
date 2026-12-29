from __future__ import annotations
import secrets, threading
class SecretVault:
    def __init__(self,max_items=1024):self._d={};self._lock=threading.Lock();self._max=max_items
    def put(self,value:str,kind='generic')->str:
        h=f'SECRET-{kind.upper()}-{secrets.token_hex(8)}'
        with self._lock:
            self._d[h]=value
            while len(self._d)>self._max:self._d.pop(next(iter(self._d)))  # bound growth: evict oldest handle
        return h
    def get(self,h:str)->str:
        with self._lock:
            if h not in self._d:raise KeyError('secret handle unavailable or expired')
            return self._d[h]
    def delete(self,h:str):
        with self._lock:self._d.pop(h,None)
    def clear(self):
        with self._lock:self._d.clear()
VAULT=SecretVault()
