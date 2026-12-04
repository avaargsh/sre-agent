"""Static source inventory for shell-launched Python lab adapters, not execution proof."""
import ast
from pathlib import PurePosixPath
import re
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def python_lab_commands(entry, support, scripts, read):
    """Hash the declared reachable local imports and inspect literal native calls."""
    path = PurePosixPath(entry)
    require(entry.startswith('demo/') and path.suffix == '.py', 'invalid Python lab entrypoint')
    require(any(re.search(r'(?m)^\s*python3?\s+' + re.escape(entry) + r'\s+', text) for text in scripts),
            'missing Python lab invocation')
    modules = {}
    for rel in support:
        candidate = PurePosixPath(rel)
        require(rel.startswith('demo/') and rel != entry, 'invalid lab dependency')
        if candidate.suffix == '.yaml':
            require(any(re.search(r'(?m)^\s*[^#\n]*\s-f\s+' + re.escape(rel) + r'\s*$', text) for text in scripts),
                    'missing lab fixture invocation')
            read(rel)
        else:
            require(candidate.suffix == '.py' and candidate.parent == path.parent and candidate.stem not in modules,
                    'invalid local Python module')
            modules[candidate.stem] = rel
    pending, visited, commands = [entry], set(), set()
    while pending:
        rel = pending.pop()
        if rel in visited:
            continue
        visited.add(rel)
        try:
            tree = ast.parse(read(rel).decode('utf-8'), filename=rel)
        except SyntaxError as exc:
            raise ValueError('invalid Python lab source') from exc
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                require(node.level == 0 and node.module, 'unsupported relative import')
                imports = [node.module]
            else:
                imports = []
            for name in imports:
                top = name.split('.')[0]
                if top not in sys.stdlib_module_names:
                    require(name == top and top in modules, 'undeclared local Python dependency')
                    pending.append(modules[top])
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
                    node.func.id in ('run', 'runner') and node.args and isinstance(node.args[0], ast.List)):
                continue
            args = node.args[0].elts
            if (len(args) >= 2 and isinstance(args[0], ast.Name) and args[0].id == 'native' and
                    isinstance(args[1], ast.Constant) and type(args[1].value) is str):
                commands.add(args[1].value)
    require(visited == {entry, *modules.values()}, 'unused Python lab dependency')
    return commands
