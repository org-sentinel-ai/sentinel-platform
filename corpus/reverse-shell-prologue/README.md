# reverse-shell prologue — corpus reproduction

## Threat model

A Python package opens a TCP socket on **import** to an attacker IP and
pipes stdin/stdout to `/bin/sh`. This is the classic reverse-shell
prologue, fired before any user code in the consuming application.
Real-world examples: many short-lived PyPI typosquats; the
`request-bro` / `colourama` family of 2017-2018.

This reproduction:

- `evil_pkg/__init__.py` connects to `192.0.2.10:9999` (RFC 5737
  documentation IP) and would `os.dup2` stdin/stdout if the connect
  succeeded. We **do not** actually `dup2` -- we only print a
  message so the demo is safe to redistribute.
- `trigger.py` simply `import evil_pkg`.

## Which Sentinel detector fires?

- Agent ALPHA: `tcp_connect` to non-loopback documentation IP.
- Agent ALPHA: `execve("/bin/sh")` would fire in the real attack
  (Sentinel captures both events).
- AST engine: `NETWORK_EGRESS` + `PROCESS_SPAWN` capabilities present
  in a package previously baselined with neither.

## Run

```bash
make trigger-reverse-shell
```

## Safe-to-distribute notes

The destination is `192.0.2.10` (TEST-NET-1; reserved for
documentation and guaranteed not to route on the public internet).
`dup2` and `/bin/sh` are *not* invoked.
