"""Shim de setuptools: la wheel trae el motor nativo precompilado.

``damned`` es Python puro en la superficie (stdlib + ``ctypes``), pero
necesita ``damned/_lib/libdamned.so``. Una wheel que contiene esa biblioteca
compartida es específica de la plataforma y puede correr en cualquier
Python 3, así que el tag se sobrescribe a ``py3-none-<platform>`` en vez del
tag ``cpXY-cpXY`` que setuptools elegiría para un módulo de extensión.

El chequeo de abajo falla temprano con un mensaje legible en vez de una
wheel que se rompe al importar.
"""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

from setuptools import Distribution, setup

try:  # setuptools >= 70.1 ships its own bdist_wheel
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover - old setuptools with the wheel package
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel


HERE = Path(__file__).resolve().parent
LIBDIR = HERE / "damned" / "_lib"
# Una biblioteca compartida por plataforma; Go la nombra según la convención del target.
LIBRARY_NAMES = ("libdamned.so", "libdamned.dylib", "damned.dll")


class BinaryDistribution(Distribution):
    """La wheel no es pura: embebe una biblioteca compartida compilada."""

    def has_ext_modules(self) -> bool:  # noqa: D102 - setuptools hook
        return True


def macos_plat_name() -> str:
    """Etiqueta macOS de la arquitectura que de verdad lleva el ``.dylib``.

    El Python de ``actions/setup-python`` en macOS es *universal2*, así que
    setuptools etiqueta la rueda como ``macosx_*_universal2`` aunque el motor
    se haya compilado solo para la arquitectura del runner.  Esa rueda
    fallaría en la otra arquitectura y, peor, los dos jobs producirían el
    mismo nombre de archivo.  Se usa la arquitectura de la máquina y el
    ``MACOSX_DEPLOYMENT_TARGET`` del build (11.0 por defecto).
    """

    arch = platform.machine()
    target = os.environ.get("MACOSX_DEPLOYMENT_TARGET", "").strip() or "11.0"
    return f"macosx-{target}-{arch}"


class bdist_wheel(_bdist_wheel):
    """Etiqueta la wheel como ``py3-none-<platform>``.

    ``has_ext_modules`` hace que setuptools produzca un tag ``cp312-cp312``
    aunque no haya dependencia del ABI de CPython (la biblioteca se carga por
    ``ctypes``). Forzar ``py3-none`` mantiene una sola wheel válida para 3.9+.
    """

    def finalize_options(self) -> None:
        super().finalize_options()
        self.root_is_pure = False
        # Respetar un --plat-name explícito; si no, en macOS no heredar el
        # universal2 del intérprete.
        if sys.platform == "darwin" and not self.plat_name_supplied:
            self.plat_name = macos_plat_name()
            self.plat_name_supplied = True

    def get_tag(self):  # noqa: D102 - wheel hook
        _, _, plat = super().get_tag()
        return "py3", "none", plat


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command in {"bdist_wheel", "build", "install"} and not any(
        (LIBDIR / name).is_file() for name in LIBRARY_NAMES
    ):
        raise SystemExit(
            f"missing native engine in {LIBDIR} "
            f"(expected one of: {', '.join(LIBRARY_NAMES)})\n"
            "Este repo no trae el código del motor nativo. Instala la rueda\n"
            "ya compilada desde PyPI (pip install damned) en vez de instalar\n"
            "en modo editable."
        )

    setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": bdist_wheel})


if __name__ == "__main__":
    main()
