"""Fast, shared traversal of syntax trees.

Several detectors look at every node of every module. ``ast.walk`` re-reads each node's fields every
time and also visits operator and context markers no detector uses. Here the field list is computed
once per node type, those markers are left out, and the node list of a whole module is kept on it.
"""
import ast
import typing

# Fields that hold text, numbers or operator/context markers, never code.
_PLAIN = {"ctx", "op", "ops", "id", "attr", "arg", "asname", "kind", "type_comment", "level", "module", "lineno",
          "conversion", "simple", "is_async", "rest", "type_ignores", "tag", "kwd_attrs", "str",
          "is_lazy"}
_SCALARS = {int, str, bool, bytes, object, type(None)}
_FIELDS = {ast.Constant: (), ast.Global: (), ast.Nonlocal: (), ast.MatchSingleton: ()}
_HOLES = {"keys", "kw_defaults"}      # lists in which None stands for `**mapping` or "no default"
# Nodes without child nodes; more than half of a tree. The parser never makes subclasses of node types, so
# comparing `node.__class__` is exact, and much cheaper than isinstance in loops over every node.
LEAVES = frozenset({ast.Constant, ast.Name, ast.alias, ast.Pass, ast.Break, ast.Continue, ast.Global, ast.Nonlocal,
                    ast.MatchSingleton})


def _holds_nodes(kind, name):
    """False for a field that never holds nodes, also one that a newer Python adds (3.13+ declares the types)."""
    if name in _PLAIN or name == "name" and kind.__name__ != "TypeAlias":      # `type X = ...` has a node as its name
        return False
    declared = getattr(kind, "_field_types", {}).get(name)
    return declared is None or not _SCALARS.issuperset(typing.get_args(declared) or (declared,))


def child_nodes(node):
    """Direct child nodes, in source order (like ``ast.iter_child_nodes`` without operators and contexts)."""
    kind = node.__class__
    fields = _FIELDS.get(kind)
    if fields is None:
        fields = _FIELDS[kind] = tuple(f for f in kind._fields if _holds_nodes(kind, f))
    if not fields:
        return ()
    out = []
    for name in fields:
        value = getattr(node, name, None)
        if value.__class__ is list:
            out += [item for item in value if item is not None] if name in _HOLES else value
        elif value is not None:
            out.append(value)
    return out


def mentions(source, *words):
    """False only when the source bytes prove that none of `words` occurs as an identifier.

    Python normalises identifiers (full-width letters are ordinary ones) and honours coding lines such as
    utf-7, so bytes prove nothing in a file that uses either. Unknown source (None) proves nothing too.
    """
    if source is None or not source.isascii() or b"coding" in b"".join(source.split(b"\n", 2)[:2]):
        return True
    return any(word in source for word in words)


def walk(node):
    """Every node below and including `node`, breadth first (like ``ast.walk``). Do not modify the result."""
    whole = isinstance(node, ast.Module)
    if whole:
        known = node.__dict__.get("_antivenom_nodes")
        if known is not None:
            return known
    order = [node]
    for current in order:
        if current.__class__ not in LEAVES:
            order += child_nodes(current)
    if whole:
        node._antivenom_nodes = order
    return order
