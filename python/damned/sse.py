# Copyright 2026 404Makaveli
# Licensed under the Apache License, Version 2.0; ver LICENSE en la raíz del repo.

"""Parseo de Server-Sent Events (``text/event-stream``, WHATWG)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Iterator, List, Optional, Union

__all__ = ["ServerSentEvent", "parse_sse_lines"]


@dataclass
class ServerSentEvent:
    """Un evento SSE ya armado: ``event`` (por defecto ``"message"``),
    ``data`` (las líneas ``data:`` del bloque unidas con ``\\n``), ``id`` y
    ``retry`` (milisegundos, si el servidor lo mandó)."""

    event: str = "message"
    data: str = ""
    id: Optional[str] = None
    retry: Optional[int] = None


def parse_sse_lines(lines: Iterable[Union[bytes, str]]) -> Iterator[ServerSentEvent]:
    """Arma ``ServerSentEvent`` a partir de líneas crudas de un stream SSE.

    Reglas (WHATWG "Server-Sent Events"):
    - una línea que empieza con ``:`` es un comentario y se ignora;
    - un campo sin ``:`` es un nombre con valor vacío;
    - ``data`` multi-línea se concatena con ``\\n``;
    - ``id`` persiste entre eventos (es el "last event id" de la conexión,
      no se resetea salvo que el servidor mande uno nuevo sin ``\\0``);
    - un bloque termina en línea vacía y ahí se emite el evento.
    """

    event_type = "message"
    data_lines: List[str] = []
    event_id: Optional[str] = None
    retry: Optional[int] = None
    has_fields = False

    for raw in lines:
        line = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw

        if line == "":
            if has_fields:
                yield ServerSentEvent(
                    event=event_type or "message",
                    data="\n".join(data_lines),
                    id=event_id,
                    retry=retry,
                )
            event_type, data_lines, has_fields = "message", [], False
            continue

        if line.startswith(":"):
            continue

        if ":" in line:
            name, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
        else:
            name, value = line, ""

        has_fields = True
        if name == "event":
            event_type = value or "message"
        elif name == "data":
            data_lines.append(value)
        elif name == "id":
            if "\x00" not in value:
                event_id = value
        elif name == "retry":
            if value.isdigit():
                retry = int(value)
        # otros nombres de campo se ignoran, como manda la spec

    if has_fields:
        yield ServerSentEvent(
            event=event_type or "message",
            data="\n".join(data_lines),
            id=event_id,
            retry=retry,
        )
