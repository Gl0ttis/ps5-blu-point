"""Payload registry.

Each payload provides a setup function:
    setup(N, buf_off, fw, diag, **kw) -> (build_cb, run_fn) or
                                          (build_cb, run_fn, build_initial)

    build_cb(r):              add payload-specific ROP to the bootstrap chain
    run_fn(conn, N, LC, LK, kernel_base, fw, ko, **kw) -> (success, msg, send_done)
        send_done(msg):       build + send the finalization chain, wait for ack
    build_initial(N, LC, LK, BUF_ADDR, CONN_FD_LOC, fw):
        optional — builds the complete initial chain (KASLR + bootstrap).
        If provided, exploit.py uses it instead of kaslr_leak.py + _build_bootstrap.
        Returns (chain_bytes, payload_size).  chain_bytes includes everything the
        PS5 needs before the host sends the next blob.
"""

_PAYLOADS = {}


def register(name, setup_path):
    _PAYLOADS[name] = setup_path


def get_payload_setup(name):
    path = _PAYLOADS.get(name)
    if path is None:
        raise ValueError(f'Unknown payload: {name}')
    mod_name, func_name = path.rsplit('.', 1)
    import importlib
    mod = importlib.import_module(mod_name)
    return getattr(mod, func_name)


register('relapse', 'chains.relapse.payload_setup')
register('vm', 'chains.vm.payload_setup')
