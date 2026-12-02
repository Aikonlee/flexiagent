"""Helpers for regression tests that execute *actual* agent source without
importing appliance-only dependencies (VPP, netplan, DB, ...).

Functions are extracted from the real source file by AST and exec'd in a
namespace populated with test stubs.  The source directory defaults to the
agent checkout containing this tests/ directory and can be redirected to a
saved baseline copy with the FW_SRC_DIR environment variable, which makes the
RED baseline independently replayable.
"""
import ast
import os
from pathlib import Path

DEFAULT_SRC_DIR = Path(__file__).resolve().parents[1]


def src_dir():
    return Path(os.environ.get("FW_SRC_DIR", DEFAULT_SRC_DIR))


def load_functions(filename, names, namespace):
    """Exec top-level functions `names` from src_dir()/filename into `namespace`."""
    path = src_dir() / filename
    tree = ast.parse(path.read_text(), filename=str(path))
    found = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    missing = [n for n in names if n not in found]
    if missing:
        raise AssertionError("%s: functions not found: %s" % (path, missing))
    module = ast.Module(body=[found[n] for n in names], type_ignores=[])
    exec(compile(module, str(path), "exec"), namespace)
    return namespace


def load_module_functions(filename, namespace):
    """Exec ALL top-level functions of src_dir()/filename into `namespace`
    (imports/constants are NOT executed; the namespace must provide them)."""
    path = src_dir() / filename
    tree = ast.parse(path.read_text(), filename=str(path))
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    exec(compile(ast.Module(body=funcs, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


def load_method(filename, class_name, method_name, namespace):
    """Exec method `class_name.method_name` as a plain function (first arg is `self`)."""
    path = src_dir() / filename
    tree = ast.parse(path.read_text(), filename=str(path))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == class_name)
    fn = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == method_name)
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(path), "exec"), namespace)
    return namespace[method_name]
