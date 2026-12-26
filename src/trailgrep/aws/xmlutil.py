"""Parse XML replies from storage services without trusting them.

A reply comes from whatever endpoint the store URL names, so it is treated as hostile
input. The parser refuses any document type declaration or entity declaration, which
rules out entity expansion ("billion laughs") and external entities, and it refuses
documents that are too large or too deeply nested. Namespaces are not processed: tags
keep the names they have in the document, without a namespace prefix added.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional
from xml.parsers import expat

MAX_XML_BYTES = 64 * 1024 * 1024
MAX_DEPTH = 64


class XmlError(ValueError):
    """The document is not well-formed XML, or uses a construct that is refused."""


def parse_xml(data: bytes, max_bytes: int = MAX_XML_BYTES) -> ET.Element:
    """Parse `data` and return the root element. Raises XmlError for anything unsafe."""
    if len(data) > max_bytes:
        raise XmlError("XML document is larger than %d bytes" % (max_bytes,))
    builder = ET.TreeBuilder()
    depth = [0]

    def start(name: str, attrs: Dict[str, str]) -> None:
        depth[0] += 1
        if depth[0] > MAX_DEPTH:
            raise XmlError("XML document is nested deeper than %d elements" % (MAX_DEPTH,))
        builder.start(_local(name), attrs)

    def end(name: str) -> None:
        depth[0] -= 1
        builder.end(_local(name))

    def refuse(*_args: Any) -> None:
        raise XmlError("XML document type and entity declarations are not accepted")

    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.UnparsedEntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    try:
        parser.Parse(data, True)
        root = builder.close()
    except expat.ExpatError as err:
        raise XmlError("malformed XML: %s" % (expat.errors.messages[err.code]
                                             if err.code < len(expat.errors.messages)
                                             else "error %d" % err.code,))
    if root is None:
        raise XmlError("empty XML document")
    return root


def _local(name: str) -> str:
    """Drop a namespace prefix: `s3:Key` becomes `Key`."""
    return name.rsplit(":", 1)[-1]


def text(element: Optional[ET.Element], path: str, default: Optional[str] = None
         ) -> Optional[str]:
    """The text of the first element at `path` below `element`, or `default`."""
    if element is None:
        return default
    found = element.find(path)
    if found is None or found.text is None:
        return default
    return found.text


def children(element: Optional[ET.Element], name: str) -> List[ET.Element]:
    """Every direct child called `name`."""
    return [] if element is None else element.findall(name)


__all__ = ["MAX_XML_BYTES", "XmlError", "children", "parse_xml", "text"]
