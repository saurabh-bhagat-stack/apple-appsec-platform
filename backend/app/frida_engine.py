"""Frida engine abstraction for iOS runtime instrumentation (Phase 1).

Our own layer over the official `frida` Python bindings (approach A); Objection is an optional fallback
(approach C, see ios_dynamic.objection_*). The engine is an interface so tools take an injected engine and
are fully unit-testable with a stub — no device, no frida install needed in tests. The real engine is
constructed server-side from a DeviceSession (never from model-supplied args), so the device password
never flows through the model."""
from __future__ import annotations
from dataclasses import dataclass, field
import time


@dataclass
class DeviceSession:
    host: str = ''
    user: str = 'mobile'
    password: str = ''                 # resolved from the vault server-side; never logged
    bundle_id: str | None = None
    jb_prefix: str = ''                # '' for rootful, '/var/jb' for rootless
    transport: str = 'usb'             # 'usb' (usbmuxd) or 'network'


class FridaUnavailable(Exception):
    pass


class RealFridaEngine:
    """Thin wrapper over the frida bindings. USB (usbmuxd) by default; remote TCP when transport='network'.
    All methods raise FridaUnavailable with a clear reason when frida or the device is not reachable."""

    def __init__(self, session: DeviceSession):
        self.s = session
        self._dev = None

    def _device(self):
        if self._dev is not None:
            return self._dev
        try:
            import frida
        except Exception as e:
            raise FridaUnavailable(f'frida bindings not installed: {e}')
        try:
            if self.s.transport == 'network' and self.s.host:
                self._dev = frida.get_device_manager().add_remote_device(self.s.host)
            else:
                self._dev = frida.get_usb_device(timeout=10)
        except Exception as e:
            raise FridaUnavailable(f'no frida device ({self.s.transport}): {e}')
        return self._dev

    def enumerate_apps(self) -> list[dict]:
        d = self._device()
        try:
            return [{'identifier': a.identifier, 'name': a.name, 'pid': a.pid} for a in d.enumerate_applications()]
        except Exception as e:
            raise FridaUnavailable(f'enumerate_applications failed: {e}')

    def run_script(self, target, js: str, spawn: bool = False, dwell: float = 1.5) -> list[dict]:
        """Attach (or spawn) target, load js, collect script messages for `dwell` seconds, unload.
        Returns the raw frida message dicts ({'type':'send'|'error', 'payload'|...})."""
        d = self._device()
        msgs: list[dict] = []
        pid = None
        try:
            if spawn:
                pid = d.spawn([target]); sess = d.attach(pid)
            else:
                sess = d.attach(target)
            scr = sess.create_script(js)
            scr.on('message', lambda m, data: msgs.append(m))
            scr.load()
            if spawn and pid is not None:
                d.resume(pid)
            time.sleep(max(0.0, min(dwell, 10.0)))
            try: scr.unload()
            except Exception: pass
            return msgs
        except FridaUnavailable:
            raise
        except Exception as e:
            raise FridaUnavailable(f'script run failed on {target}: {e}')
