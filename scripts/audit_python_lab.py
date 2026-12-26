"""Static source inventory for shell-launched Python lab adapters, not execution proof."""
import ast
from pathlib import PurePosixPath
import re
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def python_lab_commands(entry, support, scripts, read, *, replay_entry=None, workflow=None):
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
    if replay_entry is not None:
        require(replay_entry in modules.values() and type(workflow) is str, 'undeclared independent replay')
        replay_pattern = r'(?m)^\s*python3?\s+' + re.escape(replay_entry) + r'\s+'
        require(any(re.search(replay_pattern, script) for script in scripts) and
                re.search(replay_pattern, workflow) is not None, 'missing independent replay invocation')
    pending, visited, commands = [entry], set(), set()
    replay_commands = set()
    while pending:
        rel = pending.pop()
        if rel in visited:
            continue
        visited.add(rel)
        try:
            tree = ast.parse(read(rel).decode('utf-8'), filename=rel)
        except SyntaxError as exc:
            raise ValueError('invalid Python lab source') from exc
        if rel == replay_entry:
            require(any(isinstance(node, ast.FunctionDef) and node.name == 'review' for node in tree.body),
                    'missing independent review entrypoint')
        for node in ast.walk(tree):
            # A fixture can embed an adjacent Python program as exact source
            # bytes rather than import it. Bind literal Path(__file__).with_name.
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
                    node.func.attr == 'with_name' and isinstance(node.func.value, ast.Call) and
                    isinstance(node.func.value.func, ast.Name) and node.func.value.func.id == 'Path' and
                    len(node.func.value.args) == 1 and isinstance(node.func.value.args[0], ast.Name) and
                    node.func.value.args[0].id == '__file__' and len(node.args) == 1 and
                    isinstance(node.args[0], ast.Constant) and type(node.args[0].value) is str and
                    node.args[0].value.endswith('.py')):
                source = PurePosixPath(node.args[0].value)
                require(source.name == str(source) and source.stem in modules, 'undeclared embedded Python source')
                pending.append(modules[source.stem])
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
                if rel == replay_entry:
                    replay_commands.add(args[1].value)
    require(visited == {entry, *modules.values()}, 'unused Python lab dependency')
    if replay_entry is not None:
        require({'replay-pod', 'replay-events'} <= replay_commands, 'missing independent native replay commands')
    return commands
