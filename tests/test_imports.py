"""Import every module.

This exists because of a real bug.  Dropping ``from __future__ import
annotations`` turned four self-referencing return annotations, which pyupgrade
had unquoted precisely *because* the future import was present, into runtime
``NameError``s at class body execution time.  The whole test suite still passed,
because nothing imported ``launcher`` or ``driver``.

Annotations are evaluated eagerly without the future import, so importing a
module is a real check, not a formality.
"""

import importlib
import pkgutil

import pytest

import undetected_firefox

MODULES = [
    "audit",
    "binfmt",
    "cli",
    "driver",
    "install",
    "launcher",
    "patch",
    "prefs",
    "runtime",
    "suite",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name):
    importlib.import_module(f"undetected_firefox.{name}")


def test_module_list_is_complete():
    """Fail if a new module is added without being covered above."""
    found = {
        info.name
        for info in pkgutil.iter_modules(undetected_firefox.__path__)
        if not info.name.startswith("_")
    }
    assert found == set(MODULES), f"update MODULES: {found ^ set(MODULES)}"


@pytest.mark.parametrize("name", MODULES)
def test_annotations_resolve_at_runtime(name):
    """Every annotation must name something that actually exists.

    Without ``from __future__ import annotations`` a bad forward reference is a
    hard error rather than an inert string, so this catches the mistake at the
    point it is made.
    """
    import inspect
    import typing

    module = importlib.import_module(f"undetected_firefox.{name}")
    for attribute in vars(module).values():
        if not (inspect.isclass(attribute) or inspect.isfunction(attribute)):
            continue
        if getattr(attribute, "__module__", None) != module.__name__:
            continue
        try:
            typing.get_type_hints(attribute)
        except NameError as exc:
            pytest.fail(f"{module.__name__}.{attribute.__qualname__}: {exc}")
        except Exception:
            # Third-party generics we do not control can fail to resolve here;
            # only undefined names are a defect of ours.
            pass
