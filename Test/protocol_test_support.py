"""Contracts for future REAL protocol implementations; contains no crypto protocol."""

import argparse
import importlib.util
from pathlib import Path
import sys


class ProtocolRejected(Exception):
    """An actual authentication/decryption operation rejected its input."""


class MissingImplementation(Exception):
    pass


def load_adapter(path: Path | None):
    if path is None:
        raise MissingImplementation(
            "No custom protocol implementation is present. "
            "Supply --adapter path/to/your_real_adapter.py; see PROTOCOL_ADAPTERS.md."
        )
    if not path.is_file():
        raise MissingImplementation(f"Adapter file does not exist: {path}")
    specification = importlib.util.spec_from_file_location("local_protocol_adapter", path.resolve())
    if specification is None or specification.loader is None:
        raise MissingImplementation("Adapter must be a loadable Python module")
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def factory(module, name: str):
    create = getattr(module, name, None)
    if not callable(create):
        raise MissingImplementation(f"Adapter must provide {name}()")
    return create()


def parser(description: str) -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=description)
    result.add_argument("--adapter", type=Path, help="Local adapter for a real implementation")
    return result


def run(main) -> int:
    try:
        main()
    except MissingImplementation as error:
        print(f"NOT RUN: {error}")
        print("No mock protocol, successful encryption claim, or plaintext fallback is used.")
        return 2
    return 0
