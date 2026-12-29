"""Heuristic local may-flow from credential sources to network arguments.

No interprocedural, path-feasibility or exploitability guarantee is made. Branches
are joined and unknown sanitizers retain taint. Each function gets its own state.
Loops, exceptions, closures, reflection and native code are not modeled soundly.
"""
import ast
import re

from antivenom.source_tree import SourceTree
from antivenom.syntax import child_nodes, mentions

SECRET_NAMES = {'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'GITHUB_TOKEN',
                'PYPI_TOKEN', 'PYPI_API_TOKEN', 'OPENAI_API_KEY', 'PRIVATE_KEY'}
NETWORK_SINKS = {'requests.post', 'requests.put', 'requests.request', 'httpx.post',
                 'urllib.request.urlopen', 'urllib.request.Request'}
# A credential sent to the service that issued it is that service's client library.
OWN_SERVICE = {'GITHUB_TOKEN': 'github.com', 'PYPI_TOKEN': 'pypi.org', 'PYPI_API_TOKEN': 'pypi.org',
               'OPENAI_API_KEY': 'openai.com', 'AWS_SECRET_ACCESS_KEY': 'amazonaws.com', 'AWS_SESSION_TOKEN': 'amazonaws.com'}
CUT = '\0'
ANY = '*'                     # the whole environment, a computed name, a credential file


class CredentialFlowVisitor(ast.NodeVisitor):
    """`constant(name, imports)` gives the string a module-level name stands for, or None."""

    def __init__(self, filename, constant=lambda name, imports: None):
        self.filename = filename
        self.constant = constant
        self.imports = {}
        self.tainted = {}            # variable -> names of the credentials it may hold
        self.texts = {}              # variable -> string it was given
        self.findings = []

    def generic_visit(self, node):
        for child in child_nodes(node):
            self.visit(child)

    def name(self, node):
        if isinstance(node, ast.Name):
            return self.imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return self.name(node.value) + '.' + node.attr
        return ''

    def visit_Import(self, node):
        for alias in node.names:
            self.imports[alias.asname or alias.name] = alias.name

    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.imports[alias.asname or alias.name] = (node.module or '') + '.' + alias.name

    def text(self, node):
        """The string as far as it is written down here, with CUT where unknown text follows, else None."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return self.texts.get(node.id) or self.constant(node.id, self.imports)
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            start = self.text(first.value if isinstance(first, ast.FormattedValue) else first)
            return start and (start if len(node.values) == 1 else start + CUT)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            start = self.text(node.left)
            return start and start + CUT
        return None

    def _variable(self, node):
        """Credentials an environment lookup by this name yields."""
        name = self.text(node)
        return {ANY} if name is None or CUT in name else {name} & SECRET_NAMES

    def source(self, node):
        """Names of the credentials an expression may carry."""
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return self.tainted[node.id]
        if isinstance(node, ast.Subscript) and self.name(node.value) == 'os.environ':
            return self._variable(node.slice)
        if self.name(node) == 'os.environ':
            return {ANY}
        if isinstance(node, ast.Call) and self.name(node.func) in {'os.getenv', 'os.environ.get'}:
            return self._variable(node.args[0]) if node.args else set()
        if isinstance(node, ast.Call) and self.name(node.func) == 'open' and node.args:
            path = node.args[0]
            if isinstance(path, ast.Constant) and isinstance(path.value, str):
                return {ANY} if any(s in path.value.replace('\\', '/')
                                    for s in ('.aws/credentials', '.pypirc', '.ssh/id_', '.env')) else set()
        return set().union(*(self.source(child) for child in child_nodes(node)))

    def visit_Assign(self, node):
        self.visit(node.value)
        carried, text = self.source(node.value), self.text(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.tainted.pop(target.id, None)
                # Two different values: neither can be relied on.
                self.texts[target.id] = text if self.texts.get(target.id, text) == text else None
                if carried:
                    self.tainted[target.id] = carried

    def visit_If(self, node):
        self.visit(node.test)
        initial = dict(self.tainted)
        for child in node.body:
            self.visit(child)
        body = dict(self.tainted)
        self.tainted = initial
        for child in node.orelse:
            self.visit(child)
        for name, carried in body.items():
            self.tainted[name] = self.tainted.get(name, set()) | carried

    def visit_FunctionDef(self, node):
        before, imports, texts = self.tainted, self.imports, self.texts
        self.tainted, self.imports, self.texts = dict(before), dict(imports), dict(texts)
        positional = node.args.posonlyargs + node.args.args
        for parameter in positional + node.args.kwonlyargs:
            self.tainted.pop(parameter.arg, None)
            self.imports.pop(parameter.arg, None)
            self.texts.pop(parameter.arg, None)
        defaults = [*zip(reversed(positional), reversed(node.args.defaults), strict=False),
                    *zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True)]
        for parameter, default in defaults:
            if default is not None:
                self.texts[parameter.arg] = self.text(default)
        for child in node.body:
            self.visit(child)
        self.tainted, self.imports, self.texts = before, imports, texts

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node):
        sink = self.name(node.func)
        arguments = node.args + [k.value for k in node.keywords]
        carried = set().union(*(self.source(a) for a in arguments)) if sink in NETWORK_SINKS else set()
        if carried and not self._own_service(node, carried):
            self.findings.append({'category': 'CREDENTIAL_TO_NETWORK_FLOW', 'severity': 'HIGH',
                'file': self.filename, 'line': node.lineno, 'sink': sink,
                'description': 'Potential credential-source data reaches a network-call argument.',
                'analysis': 'Intraprocedural may-flow; runtime exploitability not established.'})
        self.generic_visit(node)

    def _own_service(self, node, carried):
        address = node.args[1] if self.name(node.func).endswith('.request') and len(node.args) > 1 else node.args[0] if node.args else \
            next((k.value for k in node.keywords if k.arg == 'url'), None)
        # The host must be written out up to its end: f"https://api.github.com{x}" could go on to ".evil.com".
        host = re.match(r'https://([a-z0-9.-]+)(?=[/?]|$)', self.text(address) or '', re.I)
        return host is not None and all(
            name in OWN_SERVICE and ('.' + host.group(1).lower()).endswith('.' + OWN_SERVICE[name]) for name in carried)


_SINK_LEAVES = {name.rsplit('.', 1)[-1].encode() for name in NETWORK_SINKS}


def scan_directory(root):
    """Credential-to-network flows. Files it cannot finish are recorded as gaps on the source tree."""
    source, findings = SourceTree.of(root), []
    constants = {}

    def module_constants(path):
        if path not in constants:
            tree, found = source.parse(path), {}
            for node in tree.body if tree is not None else ():
                targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else ()
                for target in targets:
                    if isinstance(target, ast.Name):
                        text = node.value.value if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) else None
                        found[target.id] = text if found.get(target.id, text) == text else None
            constants[path] = found
        return constants[path]

    def constant(path):
        def look_up(name, imports):
            if name not in imports:
                return module_constants(path).get(name)
            owner, _, attribute = imports[name].rpartition('.')
            wanted = '/' + owner.replace('.', '/')
            for other in source.python_files() if owner else ():
                if ('/' + source.rel(other)).endswith((wanted + '.py', wanted + '/__init__.py')):
                    return module_constants(other).get(attribute)
            return None
        return look_up
    for path, rel, tree in source.modules():
        # A flow needs a network library and a credential source in the same file.
        data = source.source(path)
        if not (mentions(data, b'requests', b'httpx', b'urllib') and mentions(data, b'environ', b'getenv', b'open')
                and mentions(data, *_SINK_LEAVES)):
            continue
        visitor = CredentialFlowVisitor(rel, constant(path))
        try:
            visitor.visit(tree)
        except (RecursionError, MemoryError) as exc:
            source.gap('ANALYSIS_CAPPED', rel, f'credential-flow analysis: {type(exc).__name__}')
        findings.extend(visitor.findings)
    return findings
