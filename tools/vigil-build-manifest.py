#!/usr/bin/env python3
"""Create a Vigil build/environment manifest and its governed evidence.

This script implements condition C2 of the Vigil Revision 11
implementation-readiness assessment. It captures the environment at build
time, writes governance/build_manifests/<revision>.json using the six-field
schema in assessment Section 3.1, commits the manifest in a separate
evidence commit, creates the tag refs/tags/manifest/<revision> pointing at
that evidence commit, and pushes the evidence commit and the tag.

The script refuses to write a second, different manifest for the same
revision. Every refusal exits non-zero with a clear message.

Usage (run from the release machine, inside the Vigil repository):

    python vigil-build-manifest.py [--repo PATH] [--revision SHA]
        [--evaluator-version VERSION] [--runtime-assumption TEXT]...
        [--remote NAME] [--release-branch BRANCH] [--no-push] [--dry-run]
        [--confirm-tag-restore SHA]

The canonical invocation is `python` on the release machine (Windows
11, Python 3.14.10); `py -3.14` is the explicit-version alternative.
The Windows invocation is to be verified on the release machine at
first use, because Windows behavior cannot be verified from the Linux
development VM.

Options:
    --repo PATH             Repository root. Default: current directory.
    --revision SHA          Evaluator revision (full 40-char SHA-1).
                            Default: HEAD.
    --evaluator-version V   evaluator_version constant. Default: read the
                            EVALUATOR_VERSION constant from
                            bot_engine/routing_policy.py. Required if the
                            module does not define it. If both are present
                            and disagree, the script fails.
    --runtime-assumption T  An extra runtime assumption statement. Repeat
                            to add more. The two minimum assumptions from
                            specification Section 11.5 are always included.
    --remote NAME           Git remote for the push. Default: origin.
    --release-branch BR     Expected release branch. Default: main. The
                            script refuses if the current branch is not
                            the release branch.
    --no-push               Create the evidence commit and tag locally but
                            do not push. Publication always goes through
                            the script's guarded path: run the script
                            again without --no-push to publish the
                            existing evidence. Do not push by hand.
    --dry-run               Perform every check, including the read-only
                            remote checks (live remote branch state and
                            remote tag state), and print the manifest and
                            the actions that would be taken, but write,
                            commit, tag, and push nothing.
    --confirm-tag-restore SHA
                            Confirm restoring the governed tag to the
                            named evidence commit. Only valid in the
                            recovery path, when the governed tag is
                            missing.

Exit codes: 0 on success (including the idempotent already-exists case
and a successful tag restore). Non-zero on every refusal, with a message
naming the problem and the human action required.

This script never configures GitHub settings. Tag protection for
refs/tags/manifest/* is configured by Ryan in the repository settings;
see vigil-build-release-procedure.md.

This script never creates new canonical evidence merely because the
governed tag is missing. If the tag is missing, the script searches the
repository history for the original evidence commit. If that commit can
be unambiguously located and its manifest independently verified, the
script restores the tag to it. If it cannot be located and verified
unambiguously, the script stops and requires human intervention.
"""

import argparse
import ast
import datetime
import hashlib
import json
import os
import subprocess
import sys

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_DIR = "governance/build_manifests"
EVALUATOR_MODULE = "bot_engine/routing_policy.py"
GIT_TIMEOUT_SECONDS = 30

# The two minimum runtime assumptions from specification Section 11.5.
# Both are documented assumptions, defined by the evaluator_version.
MINIMUM_RUNTIME_ASSUMPTIONS = [
    "The strict numeric grammar (specification Section 8.3) governs "
    "confidence_score literal parsing: only the strict numeric grammar "
    "is accepted, values are converted to float and confirmed finite, "
    "and negative zero is normalized to 0.0.",
    "The condition parser behavior (specification Section 8) governs "
    "condition interpretation: only the restricted condition grammar is "
    "accepted, conditions are canonicalized by the parser before "
    "fingerprinting, and semantically equivalent conditions produce the "
    "same canonical representation.",
]


class BuildError(Exception):
    """A refusal: the script stops without creating or changing evidence."""


def fail(message):
    raise BuildError(message)


def run_git(repo, args, input_text=None, check=True):
    """Run a git command in the repository. Returns stdout as text."""
    try:
        result = subprocess.run(
            ["git", "-C", repo] + args,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        fail("git command timed out after %d seconds: git %s"
             % (GIT_TIMEOUT_SECONDS, " ".join(args)))
    if check and result.returncode != 0:
        fail("git command failed (exit %d): git %s\n%s"
             % (result.returncode, " ".join(args), result.stderr.strip()))
    return result


def is_valid_revision(revision):
    if len(revision) != 40:
        return False
    return all(c in "0123456789abcdef" for c in revision)


def resolve_revision_to_commit(repo, revision):
    """Return the commit SHA for a revision, or fail if it is not a commit."""
    if not is_valid_revision(revision):
        fail("evaluator revision must be exactly 40 lowercase hexadecimal "
             "characters (a SHA-1 Git object ID); got %r" % revision)
    result = run_git(repo, ["rev-parse", "--verify",
                            revision + "^{commit}"], check=False)
    if result.returncode != 0:
        fail("evaluator revision %s does not resolve to a Git commit"
             % revision)
    return result.stdout.strip()


def current_branch(repo):
    result = run_git(repo, ["symbolic-ref", "--short", "HEAD"], check=False)
    if result.returncode != 0:
        fail("HEAD is detached; the evidence commit needs a branch to "
             "live on. Check out the release branch and run again.")
    return result.stdout.strip()


def read_tree_file(repo, revision, path):
    """Return the bytes of a file at a revision, or None if absent.

    Runs git show in binary mode so the returned bytes are exact.
    """
    try:
        result = subprocess.run(
            ["git", "-C", repo, "show", "%s:%s" % (revision, path)],
            capture_output=True, timeout=GIT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        fail("git show timed out after %d seconds"
             % GIT_TIMEOUT_SECONDS)
    if result.returncode != 0:
        return None
    return result.stdout


def list_tree_files(repo, revision):
    """Return the set of file paths in a revision's tree."""
    result = run_git(repo, ["ls-tree", "-r", "--name-only", revision])
    return set(result.stdout.splitlines())


def dotted_to_paths(dotted):
    """Return the two candidate repo-relative paths for a dotted module."""
    parts = dotted.split(".")
    return ["/".join(parts) + ".py", "/".join(parts) + "/__init__.py"]


def package_parts_for(path):
    """Return the dotted package parts containing a repo-relative file."""
    if path.endswith("__init__.py"):
        pkg = path[:-len("/__init__.py")]
    else:
        pkg = "/".join(path.split("/")[:-1])
    return [part for part in pkg.split("/") if part]


def parse_source(path, source_bytes):
    """Parse Python source bytes and return the AST tree.

    A parsing or decoding failure is a refusal, not an empty result:
    an inability to determine a file's imports must never be treated
    as though the file has no imports. The refusal names the file and
    the underlying problem.
    """
    try:
        return ast.parse(source_bytes.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError) as exc:
        fail("cannot parse Python source file %s: %s: %s"
             % (path, type(exc).__name__, exc))


def _handler_catches_import_error(handler):
    """True if an except handler catches ImportError explicitly.

    A bare except is not counted: the guard must name ImportError so
    the intent to tolerate a missing module is explicit.
    """
    node = handler.type
    if isinstance(node, ast.Name):
        return node.id == "ImportError"
    if isinstance(node, ast.Tuple):
        return any(isinstance(elt, ast.Name) and elt.id == "ImportError"
                   for elt in node.elts)
    return False


def _literal_string_list(node):
    """Return the list of strings if node is a tuple/list literal of
    string constants, else None."""
    if not isinstance(node, (ast.Tuple, ast.List)):
        return None
    values = []
    for elt in node.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            values.append(elt.value)
        else:
            return None
    return values


def _count_pattern_bindings(pattern, target):
    """Count names bound by a structural pattern matching node.

    A match case pattern can capture names: MatchAs binds its
    name, MatchMapping binds its rest name, MatchStar binds its
    name, and captures can nest inside sequences, classes, and
    alternatives. MatchValue and MatchSingleton bind nothing. An
    unknown pattern node type is counted as a binding
    (conservative: refusal rather than acceptance).
    """
    count = 0
    if isinstance(pattern, ast.MatchAs):
        if pattern.name == target:
            count += 1
        if pattern.pattern is not None:
            count += _count_pattern_bindings(pattern.pattern, target)
    elif isinstance(pattern, ast.MatchMapping):
        if pattern.rest == target:
            count += 1
        for p in pattern.patterns:
            count += _count_pattern_bindings(p, target)
    elif isinstance(pattern, ast.MatchStar):
        if pattern.name == target:
            count += 1
    elif isinstance(pattern, ast.MatchSequence):
        for p in pattern.patterns:
            count += _count_pattern_bindings(p, target)
    elif isinstance(pattern, ast.MatchClass):
        for p in pattern.patterns:
            count += _count_pattern_bindings(p, target)
        for p in pattern.kwd_patterns:
            count += _count_pattern_bindings(p, target)
    elif isinstance(pattern, ast.MatchOr):
        for p in pattern.patterns:
            count += _count_pattern_bindings(p, target)
    elif isinstance(pattern, (ast.MatchValue, ast.MatchSingleton)):
        pass
    else:
        # Unknown pattern node type: assume it could bind the
        # target, so count it and force refusal.
        count += 1
    return count


def _count_scope_bindings(scope_node, target):
    """Count bindings of `target` in a scope, not descending into
    nested scopes.

    The scope node is a Module, FunctionDef/AsyncFunctionDef, or
    ClassDef. A binding is any construct that binds the name in that
    scope: assignments (including for/with/except targets, named
    expressions, and del), function parameters (for function
    scopes), function/class/import definitions, star imports,
    global/nonlocal declarations naming the target, and structural
    pattern matching captures. Decorators, defaults, annotations,
    bases, and keywords of nested function/class definitions are
    evaluated in the enclosing scope and are scanned; lambda
    defaults are likewise scanned. Assignment expressions inside
    comprehensions bind in the containing scope and are counted;
    comprehension for-targets bind in the comprehension scope and
    are not. Nested function/class/lambda bodies are separate
    scopes and are not scanned, except for the enclosing-scope
    expressions listed above.

    Coverage is based on the enumerated constructs above, not on a
    claim that generic child traversal alone recognizes every
    possible binding. Constructs the visitor cannot classify
    safely are counted as bindings (conservative: refusal rather
    than acceptance). Known conservative false refusals: a star
    import in the scope causes refusal even if the star does not
    actually introduce the target name; a global/nonlocal
    declaration naming the target causes refusal even if the
    declaration is redundant; a generator-expression import is
    refused outright by check_dynamic_imports even if its guard
    might apply.
    """
    count = 0
    if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = scope_node.args
        all_args = list(args.posonlyargs) + list(args.args)
        if args.vararg is not None:
            all_args.append(args.vararg)
        all_args += list(args.kwonlyargs)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            if arg.arg == target:
                count += 1
        for tp in scope_node.type_params:
            if isinstance(tp, (ast.TypeVar, ast.ParamSpec,
                               ast.TypeVarTuple)):
                if tp.name == target:
                    count += 1
    elif isinstance(scope_node, ast.ClassDef):
        # Type parameters are visible in the class body; count them.
        # The class name, decorators, bases, and keywords belong to
        # the enclosing scope, not the class body, so they are not
        # counted here.
        for tp in scope_node.type_params:
            if isinstance(tp, (ast.TypeVar, ast.ParamSpec,
                               ast.TypeVarTuple)):
                if tp.name == target:
                    count += 1
    stack = list(scope_node.body)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, (ast.Store, ast.Del)) and node.id == target:
                count += 1
            continue
        if isinstance(node, ast.NamedExpr):
            if isinstance(node.target, ast.Name) and node.target.id == target:
                count += 1
            stack.append(node.value)
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name == target:
                count += 1
            # Decorators, defaults, and annotations are evaluated in
            # the enclosing scope. The body is a nested scope.
            stack.extend(node.decorator_list)
            for d in node.args.defaults:
                stack.append(d)
            for d in node.args.kw_defaults:
                if d is not None:
                    stack.append(d)
            for arg in (list(node.args.posonlyargs) + list(node.args.args)
                        + list(node.args.kwonlyargs)):
                if arg.annotation is not None:
                    stack.append(arg.annotation)
            if node.args.vararg is not None:
                if node.args.vararg.annotation is not None:
                    stack.append(node.args.vararg.annotation)
            if node.args.kwarg is not None:
                if node.args.kwarg.annotation is not None:
                    stack.append(node.args.kwarg.annotation)
            if node.returns is not None:
                stack.append(node.returns)
            for tp in node.type_params:
                if isinstance(tp, (ast.TypeVar, ast.ParamSpec,
                                   ast.TypeVarTuple)):
                    if tp.name == target:
                        count += 1
            continue
        if isinstance(node, ast.ClassDef):
            if node.name == target:
                count += 1
            # Decorators, bases, and keywords are evaluated in the
            # enclosing scope. The body is a nested scope.
            stack.extend(node.decorator_list)
            stack.extend(node.bases)
            for kw in node.keywords:
                stack.append(kw.value)
            for tp in node.type_params:
                if isinstance(tp, (ast.TypeVar, ast.ParamSpec,
                                   ast.TypeVarTuple)):
                    if tp.name == target:
                        count += 1
            continue
        if isinstance(node, ast.Lambda):
            # Defaults are evaluated in the enclosing scope. The body
            # is a nested scope.
            for d in node.args.defaults:
                stack.append(d)
            for d in node.args.kw_defaults:
                if d is not None:
                    stack.append(d)
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp,
                             ast.GeneratorExp)):
            # A comprehension has its own scope. Its for-targets do
            # not bind in the enclosing scope. But any assignment
            # expression (walrus) inside the comprehension binds in
            # the containing scope. Scan the entire comprehension
            # subtree for NamedExpr nodes and count those whose
            # target matches. This is conservative: a NamedExpr inside
            # a lambda body within the comprehension binds in the
            # lambda scope, not the enclosing scope, but counting it
            # only causes a refusal, never an unsafe acceptance.
            for child in ast.walk(node):
                if isinstance(child, ast.NamedExpr):
                    if isinstance(child.target, ast.Name):
                        if child.target.id == target:
                            count += 1
            continue
        if isinstance(node, ast.Match):
            # The subject is evaluated in the enclosing scope.
            stack.append(node.subject)
            for case in node.cases:
                count += _count_pattern_bindings(case.pattern, target)
                if case.guard is not None:
                    stack.append(case.guard)
                stack.extend(case.body)
            continue
        if isinstance(node, ast.ExceptHandler):
            if node.name == target:
                count += 1
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            # A global/nonlocal declaration changes how the target
            # resolves in this scope. Its effects cannot be safely
            # resolved by counting alone, so naming the target
            # counts as a binding and forces refusal.
            if target in node.names:
                count += 1
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if (alias.asname or alias.name.split(".")[0]) == target:
                    count += 1
            continue
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    # A star import can introduce names that cannot
                    # be determined from the import statement alone.
                    # Treat it as an ambiguous binding and refuse.
                    count += 1
                elif (alias.asname or alias.name) == target:
                    count += 1
            continue
        stack.extend(ast.iter_child_nodes(node))
    return count


def _build_parent_map(tree):
    """Return a dict mapping each AST node to its parent node."""
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    return parents


def _enclosing_scope(node, parents):
    """Return the nearest Module, FunctionDef/AsyncFunctionDef, or
    ClassDef ancestor of a node, or None.

    A class body is a containing scope: a loop and a dynamic import
    can both occur inside the same class body, and bindings in that
    body (including pattern-matching captures) can invalidate the
    loop-variable proof. The class name, decorators, bases, and
    keywords belong to the enclosing scope, but the class body
    itself is scanned by _count_scope_bindings when it is the
    enclosing scope.
    """
    current = node
    while current is not None:
        if isinstance(current, (ast.Module, ast.FunctionDef,
                                ast.AsyncFunctionDef, ast.ClassDef)):
            return current
        current = parents.get(current)
    return None


def _call_is_guarded(call_node, parents):
    """True if the call sits in the body of a try whose handlers
    catch ImportError explicitly.

    The walk stops at a nested function, lambda, or generator
    expression boundary: a try in an outer scope does not guard a
    call whose execution is deferred until the function is invoked
    or the generator is iterated. A class body or a (non-generator)
    comprehension executes immediately, so an enclosing try does
    guard those.
    """
    current = call_node
    while True:
        parent = parents.get(current)
        if parent is None:
            return False
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.Lambda, ast.GeneratorExp)):
            # Deferred execution: an enclosing try does not guard a
            # call inside a nested function, lambda, or generator
            # expression.
            return False
        if isinstance(parent, (ast.Try, ast.TryStar)):
            if current in parent.body:
                if any(_handler_catches_import_error(handler)
                       for handler in parent.handlers):
                    return True
        current = parent


def _inside_generator_exp(call_node, parents):
    """True if the call sits inside a generator expression.

    A dynamic import in a generator expression body is deferred
    until iteration, so an enclosing try/except ImportError around
    generator creation does not necessarily guard its execution.
    Such imports are refused outright by check_dynamic_imports.
    """
    current = call_node
    while True:
        parent = parents.get(current)
        if parent is None:
            return False
        if isinstance(parent, ast.GeneratorExp):
            return True
        current = parent


def _resolve_loop_variable(call_node, arg_name, parents):
    """Attempt Pattern 2 resolution for a Name argument.

    Returns the list of literal module names if the call sits inside
    a qualifying for loop, else None. The loop must be the
    immediately enclosing for statement, its target must be the
    argument name, its iterable must be a literal tuple or list of
    strings written directly in the loop header, and within the
    enclosing scope (module, function, or class body) the loop
    target must be the only binding of that name. A nested scope
    between the call and the loop, a call in the loop iterable or
    orelse, or a call nested in a try handler rather than a try body
    all fail resolution. A call inside a generator expression is
    refused outright by check_dynamic_imports before this function
    is reached.
    """
    current = call_node
    while True:
        parent = parents.get(current)
        if parent is None:
            return None
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.Lambda, ast.ClassDef, ast.ListComp,
                               ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Nested scope: the call cannot inherit the loop's proof.
            return None
        if isinstance(parent, (ast.Try, ast.TryStar)):
            # The call must sit in the try body, not in a handler,
            # final body, or orelse.
            if current not in parent.body:
                return None
            current = parent
            continue
        if isinstance(parent, ast.For):
            # The immediately enclosing for statement. The call must
            # sit in its body (not the iterable or the orelse).
            if current not in parent.body:
                return None
            target = parent.target
            if not isinstance(target, ast.Name):
                return None
            if target.id != arg_name:
                return None
            literals = _literal_string_list(parent.iter)
            if literals is None:
                return None
            scope = _enclosing_scope(parent, parents)
            if scope is None:
                return None
            if _count_scope_bindings(scope, arg_name) != 1:
                return None
            return literals
        current = parent


def _resolve_bounded_import_module(call_node, parents):
    """Resolve one import_module call to literal module names, or None.

    Supports only a direct string literal argument, or a loop
    variable iterating directly over a literal tuple or list of
    strings in the immediately enclosing for statement (Pattern 2).
    Relative names, empty names, extra arguments, keywords, computed
    names, and any other form return None (the caller refuses).
    """
    if len(call_node.args) != 1 or call_node.keywords:
        return None
    arg = call_node.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        if not arg.value or arg.value.startswith("."):
            return None
        return [arg.value]
    if isinstance(arg, ast.Name):
        return _resolve_loop_variable(call_node, arg.id, parents)
    return None


def check_dynamic_imports(path, tree):
    """Refuse unresolvable dynamic imports; resolve bounded ones.

    AST inspection cannot determine what a dynamic import loads in
    general, so the dependency inventory cannot be guaranteed
    complete when a scope file calls importlib.import_module or
    __import__. Two bounded patterns are resolvable and are
    accepted: a direct string literal argument, and a loop variable
    iterating directly over a literal tuple or list of strings in
    the immediately enclosing for statement, where the loop target
    is the only binding of that name in the enclosing scope
    (module, function, or class body; see _resolve_loop_variable).
    Other recognized dynamic-import calls that cannot be resolved by
    the two bounded patterns are refused, including direct "__import__"
    calls and computed or parameter-dependent "import_module" calls.
    Assignment-bound aliases of "import_module", "eval", "exec", or
    "__import__" are not recognized and are outside the guarantee.
    This script refuses eval() and exec()
    calls by bare name, calls through names imported from builtins
    (including under an import alias), and attribute calls on the builtins
    module (builtins.eval, builtins.exec, builtins.__import__),
    including through an aliased module name. Refusal applies to direct
    calls through a recognized name: a bare __import__ call, a recognized
    importlib.import_module call, a bare eval or exec call, a call through
    a name imported from builtins under its imported name or an import
    alias, and an attribute call on the builtins module under its imported
    name or an import alias. A call through a name bound by assignment is
    not recognized and is outside the guarantee.
    Dynamic imports inside generator expression bodies are refused
    outright, because their execution is deferred until iteration
    and no enclosing guard can be proven to apply. A star import
    from a module other than importlib or builtins is counted as
    an ambiguous binding in the Pattern 2 binding count, so it
    causes refusal of a Pattern 2 resolution in that scope; it
    does not by itself cause refusal of a direct string-literal
    import. This script
    refuses a star import from importlib or from builtins
    (`from importlib import *`, `from builtins import *`) on
    presence, regardless of whether a bare call follows. The
    evaluator module
    itself always refuses on any dynamic import; bounded
    resolution never applies to it.

    The binding analysis covers the constructs enumerated in
    _count_scope_bindings and _count_pattern_bindings; it does not
    claim universal coverage based on generic child traversal
    alone. Constructs that cannot be classified safely are counted
    as bindings, which forces refusal. Known conservative false
    refusals: generator-expression imports, star imports, and
    global/nonlocal declarations naming the target.

    Known gaps, not covered behavior: assignment aliases of
    import_module, eval, exec, or __import__; literal-string
    getattr and subscript forms; constant-computable string
    expressions; forms whose values depend on runtime state;
    runtime namespace indirection such as vars() or globals();
    and the residual environmental and native-extension mechanisms
    (Categories 1 and 2). These forms pass silently and are
    recorded in the coverage inventory, not refused by this script.

    Returns a dict mapping each resolved dotted module name to
    True when every occurrence is guarded by try/except ImportError,
    else False.
    """
    importlib_names = set()
    import_module_names = set()
    builtins_names = set()
    builtins_module_names = {"__builtins__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib":
                    importlib_names.add(alias.asname or "importlib")
                elif alias.name == "importlib.import_module":
                    if alias.asname:
                        import_module_names.add(alias.asname)
                    else:
                        importlib_names.add("importlib")
                elif alias.name.startswith("importlib."):
                    if not alias.asname:
                        importlib_names.add("importlib")
                elif alias.name == "builtins":
                    builtins_module_names.add(alias.asname or "builtins")
        elif isinstance(node, ast.ImportFrom) and node.module == "importlib":
            for alias in node.names:
                if alias.name == "*":
                    fail("scope file %s uses a star import "
                         "(from importlib import *), so the dependency "
                         "inventory cannot be guaranteed complete. Remove "
                         "the star import and run again." % path)
                elif alias.name == "import_module":
                    import_module_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "builtins":
            for alias in node.names:
                if alias.name == "*":
                    fail("scope file %s uses a star import "
                         "(from builtins import *), so the dependency "
                         "inventory cannot be guaranteed complete. Remove "
                         "the star import and run again." % path)
                elif alias.name in ("eval", "exec", "__import__"):
                    builtins_names.add(alias.asname or alias.name)
    allow_bounded = (path != EVALUATOR_MODULE)
    parents = _build_parent_map(tree)
    resolved = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "__import__":
            fail("scope file %s uses a dynamic import (__import__), so "
                 "the dependency inventory cannot be guaranteed "
                 "complete. Remove the dynamic import and run again."
                 % path)
        if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
            fail("scope file %s uses a dynamic import (%s), so "
                 "the dependency inventory cannot be guaranteed "
                 "complete. Remove the dynamic import and run again."
                 % (path, func.id))
        if isinstance(func, ast.Name) and func.id in builtins_names:
            fail("scope file %s uses a dynamic import (%s), so "
                 "the dependency inventory cannot be guaranteed "
                 "complete. Remove the dynamic import and run again."
                 % (path, func.id))
        if isinstance(func, ast.Attribute) and \
                func.attr in ("eval", "exec", "__import__") and \
                isinstance(func.value, ast.Name) and \
                func.value.id in builtins_module_names:
            fail("scope file %s uses a dynamic import (builtins.%s), so "
                 "the dependency inventory cannot be guaranteed "
                 "complete. Remove the dynamic import and run again."
                 % (path, func.attr))
        is_import_module = False
        if isinstance(func, ast.Attribute) and func.attr == "import_module":
            if isinstance(func.value, ast.Name) and \
                    func.value.id in importlib_names:
                is_import_module = True
        elif isinstance(func, ast.Name) and func.id in import_module_names:
            is_import_module = True
        if not is_import_module:
            continue
        if _inside_generator_exp(node, parents):
            # A dynamic import in a generator expression body is
            # deferred until iteration. An enclosing try/except
            # ImportError around generator creation does not
            # necessarily guard its execution, so the guard cannot
            # be proven to apply at iteration time. Refuse outright.
            fail("scope file %s uses a dynamic import "
                 "(importlib.import_module), so the dependency "
                 "inventory cannot be guaranteed complete. Remove "
                 "the dynamic import and run again." % path)
        if not allow_bounded:
            fail("scope file %s uses a dynamic import "
                 "(importlib.import_module), so the dependency "
                 "inventory cannot be guaranteed complete. Remove "
                 "the dynamic import and run again." % path)
        names = _resolve_bounded_import_module(node, parents)
        if names is None:
            fail("scope file %s uses a dynamic import "
                 "(importlib.import_module), so the dependency "
                 "inventory cannot be guaranteed complete. Remove "
                 "the dynamic import and run again." % path)
        guarded = _call_is_guarded(node, parents)
        for name in names:
            if name in resolved:
                resolved[name] = resolved[name] and guarded
            else:
                resolved[name] = guarded
    return resolved


def imported_module_names(importing_path, source_bytes):
    """Return candidate dotted module names imported by a source file.

    Covers `import x.y`, `from x import y` (both x and x.y, since y may
    be a submodule), and relative imports (`from . import y`,
    `from .x import y`, `from .. import y`). A parsing failure is a
    refusal (see parse_source); dynamic imports are refused as well.
    """
    tree = parse_source(importing_path, source_bytes)
    check_dynamic_imports(importing_path, tree)
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                if node.module:
                    names.append(node.module)
                    for alias in node.names:
                        names.append(node.module + "." + alias.name)
            else:
                package = package_parts_for(importing_path)
                keep = len(package) - node.level + 1
                if keep < 0:
                    continue
                base = package[:keep]
                if node.module:
                    base = base + node.module.split(".")
                    names.append(".".join(base))
                for alias in node.names:
                    names.append(".".join(base + [alias.name]))
    return names


def absolute_top_levels(importing_path, source_bytes):
    """Return the top-level names of absolute imports in a source file,
    plus its resolved dynamic imports.

    Returns a (tops, dynamic) tuple: tops is the list of top-level
    names of absolute imports, and dynamic maps each resolved dynamic
    dotted module name to True when every occurrence is guarded by
    try/except ImportError. A parsing failure is a refusal (see
    parse_source); dynamic imports are refused as well, unless they
    resolve to a fixed set of literal module names (see
    check_dynamic_imports).
    """
    tree = parse_source(importing_path, source_bytes)
    dynamic = check_dynamic_imports(importing_path, tree)
    tops = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                tops.append(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                tops.append(node.module.split(".")[0])
    return tops, dynamic


def evaluator_source_scope(repo, revision):
    """Compute the evaluator source scope (spec Section 9.7).

    The scope is the transitive closure of repository-controlled Python
    modules reachable from bot_engine/routing_policy.py, computed from
    the committed revision's tree UNION the working tree. External
    imports are not scope; they are dependencies.

    Returns a set of repo-relative .py paths. Fails if the evaluator
    module is not present in the revision's tree.
    """
    tree_files = list_tree_files(repo, revision)
    if EVALUATOR_MODULE not in tree_files:
        fail("evaluator module %s is not present in revision %s; "
             "canonical evidence cannot be created for an evaluator "
             "that does not exist in that revision"
             % (EVALUATOR_MODULE, revision))
    scope = set()
    queue = [EVALUATOR_MODULE]
    while queue:
        path = queue.pop(0)
        if path in scope:
            continue
        scope.add(path)
        # Enqueue the __init__.py of each containing package so their
        # imports are discovered and traversed in the same pass. An
        # initializer added only to the final file set would bypass
        # dependency discovery and could leave the scope incomplete.
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            init = "/".join(parts[:i]) + "/__init__.py"
            if init in scope:
                continue
            if init in tree_files or os.path.isfile(
                    os.path.join(repo, init)):
                queue.append(init)
        # Parse the committed version and the working-tree version; the
        # union of their imports is the union scope.
        sources = []
        committed = read_tree_file(repo, revision, path)
        if committed is not None:
            sources.append(committed)
        working_path = os.path.join(repo, path)
        if os.path.isfile(working_path):
            with open(working_path, "rb") as handle:
                sources.append(handle.read())
        for source in sources:
            for name in imported_module_names(path, source):
                for candidate in dotted_to_paths(name):
                    if candidate in tree_files or os.path.isfile(
                            os.path.join(repo, candidate)):
                        if candidate not in scope:
                            queue.append(candidate)
    return scope


def parse_status_z(output):
    """Parse `git status --porcelain -z` output into (status, path) pairs.

    With -z, entries are NUL-separated. A rename (R) or copy (C) entry
    occupies two fields: the status and old path, then the new path.
    Returns a list of (status_code, path) pairs, using the new path
    for renames and copies.
    """
    fields = output.split("\0")
    entries = []
    i = 0
    while i < len(fields):
        field = fields[i]
        if not field:
            i += 1
            continue
        status = field[:2]
        path = field[3:]
        if status[0] in ("R", "C"):
            i += 1
            if i < len(fields) and fields[i]:
                path = fields[i]
        entries.append((status, path))
        i += 1
    return entries


def check_source_state(repo, revision, scope):
    """Verify the evaluator source state before creating evidence.

    Returns a list of differences found. An empty list means the
    working tree matches the recorded revision for the whole evaluator
    source scope: no status entry touches a scope file, every scope
    file exists in the working tree, and every scope file's bytes match
    the revision exactly. Any difference is a refusal: the manifest
    would describe an environment for source that is not the recorded
    revision, and the manifest has no field for working-tree status.
    """
    differences = []
    result = run_git(repo, ["status", "--porcelain",
                            "--untracked-files=all", "-z"])
    for status, path in parse_status_z(result.stdout):
        if path in scope:
            differences.append("uncommitted change to scope file %s "
                               "(status %s)" % (path, status.strip()))
    for path in sorted(scope):
        working_path = os.path.join(repo, path)
        committed = read_tree_file(repo, revision, path)
        if committed is None:
            # The file is in the scope but not in the selected
            # revision's tree: it exists only in the working tree
            # (for example, an ignored file) and cannot be verified
            # against the recorded revision. It must not silently
            # become part of the evidence scope.
            differences.append("scope file %s is not present in "
                               "revision %s; it exists only in the "
                               "working tree and cannot be verified "
                               "against the recorded revision"
                               % (path, revision))
            continue
        if not os.path.isfile(working_path):
            differences.append("scope file %s is present in revision %s "
                               "but missing from the working tree"
                               % (path, revision))
            continue
        with open(working_path, "rb") as handle:
            working = handle.read()
        if working != committed:
            differences.append("scope file %s differs between the working "
                               "tree and revision %s" % (path, revision))
    return differences


def read_evaluator_version(repo, revision, scope):
    """Read the EVALUATOR_VERSION constant from the evaluator module.

    Parsed with ast (no import, no side effects). Returns the string
    value, or None if the module does not define it.
    """
    working_path = os.path.join(repo, EVALUATOR_MODULE)
    source = None
    if os.path.isfile(working_path):
        with open(working_path, "rb") as handle:
            source = handle.read()
    else:
        source = read_tree_file(repo, revision, EVALUATOR_MODULE)
    if source is None:
        return None
    try:
        tree = ast.parse(source.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and \
                        target.id == "EVALUATOR_VERSION":
                    if isinstance(node.value, ast.Constant) and \
                            isinstance(node.value.value, str):
                        return node.value.value
    return None


def _normalize_distribution_name(name):
    """Normalize a distribution name per PEP 503.

    Lowercase, with runs of "-", "_", "." replaced by "-". Two names
    that normalize to the same string name the same distribution.
    """
    import re
    return re.sub(r"[-_.]+", "-", name).lower()


def _resolve_declared_distribution(dep_name, requirement, required_by):
    """Resolve one declared dependency to its installed version.

    dep_name is the normalized (PEP 503) distribution name from the
    requirement; requirement is the parsed packaging Requirement;
    required_by is the normalized name of the distribution that
    declares the dependency. Fails loudly if the distribution cannot
    be determined, if the metadata is ambiguous or duplicated, if no
    installed version can be established, or if the installed version
    does not satisfy the declared version specifier. Returns the
    installed version string.
    """
    import importlib.metadata
    matches = []
    for dist in importlib.metadata.distributions():
        try:
            raw_name = dist.metadata["Name"]
        except Exception:
            continue
        if raw_name is None:
            continue
        if _normalize_distribution_name(raw_name) == dep_name:
            matches.append(dist)
    if not matches:
        fail("cannot determine the installed distribution for declared "
             "dependency %r required by %r; the environment cannot be "
             "captured exactly" % (dep_name, required_by))
    if len(matches) > 1:
        versions = sorted({dist.version for dist in matches
                           if dist.version is not None})
        fail("the installed distribution for declared dependency %r "
             "required by %r is ambiguous: %d installed distributions "
             "share that name (%s). The dependency cannot be recorded "
             "unambiguously. Human resolution is required."
             % (dep_name, required_by, len(matches),
                ", ".join(versions) if versions else "no recorded "
                "versions"))
    version = matches[0].version
    if version is None:
        fail("installed distribution %r for declared dependency %r has "
             "no recorded version" % (dep_name, required_by))
    if requirement.specifier and not requirement.specifier.contains(
            version):
        fail("installed distribution %r version %s does not satisfy the "
             "declared version specifier %r required by %r"
             % (dep_name, version, str(requirement.specifier),
                required_by))
    return version


def _recursive_dependency_closure(dependencies):
    """Extend the directly discovered dependencies with the recursive
    declared-dependency closure.

    dependencies maps normalized distribution names to installed
    versions (the phase-1 direct discovery result). For each recorded
    distribution, reads its declared runtime dependencies with
    importlib.metadata.requires(), evaluates each requirement's
    environment marker against the actual build environment (no extras
    are requested by the build, so extra-gated requirements do not
    apply), resolves each applicable requirement by normalized
    distribution name, verifies the installed version satisfies the
    declared specifier, and recurses with cycle protection (each
    distribution is walked once and recorded once). A distribution
    with valid, readable metadata and no Requires-Dist entries is a
    legitimate leaf: it is recorded and recursion stops for it. Any
    declared dependency that cannot be established fails loudly.
    Returns the extended dict; the six-field manifest schema is
    unchanged.
    """
    import importlib.metadata
    try:
        from packaging.requirements import Requirement
    except ImportError:
        fail("the packaging library is required to evaluate declared "
             "dependencies (environment markers and version "
             "specifiers). Install packaging and run again.")
    queue = sorted(dependencies)
    while queue:
        name = queue.pop(0)
        try:
            declared = importlib.metadata.requires(name)
        except importlib.metadata.PackageNotFoundError:
            fail("cannot establish the declared dependencies of "
                 "installed distribution %r: its metadata cannot be "
                 "read. The environment cannot be captured exactly."
                 % name)
        except Exception as error:
            fail("cannot establish the declared dependencies of "
                 "installed distribution %r: reading its metadata "
                 "failed (%s: %s). The environment cannot be captured "
                 "exactly."
                 % (name, type(error).__name__, error))
        if not declared:
            continue
        for req_string in declared:
            try:
                req = Requirement(req_string)
            except ValueError:
                fail("declared dependency %r of distribution %r cannot "
                     "be parsed; the metadata is insufficient to "
                     "capture the environment exactly."
                     % (req_string, name))
            if req.marker is not None and not req.marker.evaluate():
                continue
            dep_name = _normalize_distribution_name(req.name)
            if dep_name in dependencies:
                if req.specifier and not req.specifier.contains(
                        dependencies[dep_name]):
                    fail("installed distribution %r version %s does not "
                         "satisfy the declared version specifier %r "
                         "required by %r"
                         % (dep_name, dependencies[dep_name],
                            str(req.specifier), name))
                continue
            version = _resolve_declared_distribution(dep_name, req, name)
            dependencies[dep_name] = version
            queue.append(dep_name)
    return dependencies


def _attribute_dotted_import(candidates, search_paths, finders,
                             metadata_index, case_normalize=None,
                             allow_unresolved=False):
    """Attribute one external import to an enumerated distribution.

    candidates is an ordered list of dotted module names for one
    import statement, longest first. For `import a.b` the candidate
    is ["a.b"]. For `from a import b` the candidates are ["a.b",
    "a"], because b may be a submodule of a or an attribute of a;
    the first candidate that resolves to a filesystem file wins. A
    candidate fails (and the next is tried) when a component has no
    spec in any search location, or when an intermediate component
    is a regular module rather than a package, so the name cannot
    be a module path. A candidate that resolves to something that
    exists but cannot be attributed is a refusal, not a fall-through:
    a namespace package with no single file, a loader outside the
    filesystem allowlist, a missing origin, or a bytecode file with
    no source file. Falling through to the shorter name there would
    misattribute the import.

    Resolution uses only explicitly constructed standard FileFinder
    instances, one per accepted directory, built by the caller from
    the run's fixed search paths and extended on demand for package
    search locations. sys.path_hooks, sys.path_importer_cache, and
    sys.meta_path are never consulted, and no parent-package code is
    executed. Fully qualified dotted names are passed to
    FileFinder.find_spec. Namespace portions aggregate across
    directories; a regular package or module found in a later
    directory wins over earlier namespace portions; the first
    regular spec in path order wins.

    search_paths is the run's fixed absolute search directories, in
    order. finders is a mutable dict mapping directory to its
    FileFinder, built once per run and extended on demand.
    metadata_index is a list of (name, version, located_files,
    error) records, one per distribution returned by the successful
    installed-distribution metadata enumeration; located_files is
    the list of absolute installed paths from the distribution's
    file metadata, or None when its file metadata cannot be read;
    error names the reason. Records with error set or files None
    are UNKNOWN.

    Classification per record: OWNER when its files list the
    resolved module file (compared by full-path equality after
    abspath and normcase(normpath()), as named, without resolving
    symlinks); EXCLUDED when its files were read and do not list
    it; UNKNOWN when its file metadata cannot be read. Exactly one
    OWNER and zero UNKNOWN records the distribution; otherwise the
    run is refused. packages_distributions() is never consulted,
    and top_level.txt is never used as evidence.

    case_normalize is the path case rule, default
    os.path.normcase (platform semantics). It exists so the Windows
    case-insensitive behavior can be exercised on any platform.
    allow_unresolved, when True, returns None instead of refusing
    when no candidate resolves to any filesystem file; the caller
    uses this for guarded dynamic imports, where absence is
    tolerated. A candidate that resolves to something
    unattributable still refuses.

    Returns (normalized distribution name, version), or None when
    allow_unresolved and nothing resolves. Raises BuildError (via
    fail()) on every refusal. The result is unique attribution
    according to the enumerated distributions' installed-file
    metadata for a filesystem candidate. It does not establish that
    Python's runtime import machinery will select that candidate,
    does not independently establish the completeness of the
    metadata enumeration, and does not verify RECORD integrity.
    """
    import importlib.machinery
    import importlib.util

    if case_normalize is None:
        case_normalize = os.path.normcase

    def path_key(path):
        return case_normalize(
            os.path.normpath(os.path.abspath(path)))

    loader_details = (
        (importlib.machinery.ExtensionFileLoader,
         importlib.machinery.EXTENSION_SUFFIXES),
        (importlib.machinery.SourceFileLoader,
         importlib.machinery.SOURCE_SUFFIXES),
        (importlib.machinery.SourcelessFileLoader,
         importlib.machinery.BYTECODE_SUFFIXES),
    )

    def finder_for(directory):
        finder = finders.get(directory)
        if finder is None:
            finder = importlib.machinery.FileFinder(
                directory, *loader_details)
            finders[directory] = finder
        return finder

    def resolve_candidate(dotted):
        """Resolve one dotted module name to a filesystem file.

        Returns ("file", path) when the name resolves to a single
        filesystem module file, or ("missing", None) when a
        component has no spec in any search location or an
        intermediate component is a regular module rather than a
        package. Raises BuildError when the name resolves to a
        namespace package with no single file, a loader outside
        the filesystem allowlist, a missing origin, or a bytecode
        file with no source file.
        """
        parts = dotted.split(".")
        search_locations = list(search_paths)
        spec = None
        for index in range(len(parts)):
            qualified = ".".join(parts[:index + 1])
            regular = None
            portions = []
            for directory in search_locations:
                try:
                    found = finder_for(directory).find_spec(qualified)
                except (ImportError, ValueError, OSError):
                    found = None
                if found is None:
                    continue
                if found.loader is None and \
                        found.submodule_search_locations is not None:
                    portions.extend(
                        str(location)
                        for location in found.submodule_search_locations)
                else:
                    regular = found
                    break
            if regular is not None:
                spec = regular
                if index == len(parts) - 1:
                    break
                locations = spec.submodule_search_locations
                if locations is None:
                    return ("missing", None)
                search_locations = [str(location) for location in locations]
            elif portions:
                if index == len(parts) - 1:
                    fail("external import %r resolves to a namespace "
                         "package with no single module file; the "
                         "dependency cannot be recorded "
                         "unambiguously. Human resolution is required."
                         % dotted)
                search_locations = portions
                spec = None
            else:
                return ("missing", None)
        if spec is None:
            return ("missing", None)
        if not isinstance(spec.loader, (
                importlib.machinery.SourceFileLoader,
                importlib.machinery.SourcelessFileLoader,
                importlib.machinery.ExtensionFileLoader)):
            fail("external import %r resolved to a module whose "
                 "loader is not a standard filesystem loader; the "
                 "dependency cannot be recorded unambiguously. "
                 "Human resolution is required." % dotted)
        origin = spec.origin
        if origin is None or not os.path.lexists(origin):
            fail("external import %r resolved to a module file that "
                 "does not exist; the dependency cannot be recorded. "
                 "Human resolution is required." % dotted)
        if isinstance(spec.loader,
                      importlib.machinery.SourcelessFileLoader) or \
                origin.endswith(".pyc"):
            try:
                source = importlib.util.source_from_cache(origin)
            except ValueError:
                fail("external import %r resolved to a cached "
                     "bytecode file with no attributable source file; "
                     "the dependency cannot be recorded. Human "
                     "resolution is required." % dotted)
            if not os.path.lexists(source):
                fail("external import %r resolved to a cached "
                     "bytecode file with no attributable source file; "
                     "the dependency cannot be recorded. Human "
                     "resolution is required." % dotted)
            return ("file", source)
        return ("file", origin)

    target = None
    resolved_name = None
    for dotted in candidates:
        outcome, path = resolve_candidate(dotted)
        if outcome == "file":
            target = path
            resolved_name = dotted
            break
    if target is None:
        if allow_unresolved:
            return None
        fail("cannot resolve external import %r to an installed "
             "filesystem module file using the supported filesystem "
             "resolution; the dependency inventory cannot be "
             "guaranteed complete. Human resolution is required."
             % candidates[0])
    target_key = path_key(target)
    owners = []
    unknowns = []
    for record in metadata_index:
        dist_name, version, files, error = record
        if error is not None or files is None:
            unknowns.append((dist_name, error))
            continue
        for located in files:
            if path_key(located) == target_key:
                owners.append((dist_name, version))
                break
    if unknowns:
        fail("cannot attribute external import %r: %d enumerated "
             "distribution(s) have unusable installed-file metadata "
             "(%s), so unique attribution according to the "
             "enumerated distributions' installed-file metadata "
             "cannot be established. Human resolution is required."
             % (resolved_name, len(unknowns),
                ", ".join(sorted(
                    name if name is not None
                    else "<unidentified distribution>"
                    for name, _ in unknowns))))
    if not owners:
        fail("no enumerated distribution's installed-file metadata "
             "lists the resolved module file for external import %r; "
             "the dependency inventory cannot be guaranteed "
             "complete. Human resolution is required." % resolved_name)
    if len(owners) > 1:
        fail("the resolved module file for external import %r is "
             "listed by more than one enumerated distribution's "
             "installed-file metadata (%s); the dependency cannot "
             "be recorded unambiguously. Human resolution is "
             "required."
             % (resolved_name,
                ", ".join(sorted(name for name, _ in owners))))
    dist_name, version = owners[0]
    if version is None:
        fail("the distribution %r attributing external import %r "
             "has no recorded version" % (dist_name, resolved_name))
    return _normalize_distribution_name(dist_name), version


def external_dependencies(repo, revision, scope):
    """Compute the external packages on the evaluator path.

    Parses the imports of every module in the scope, excludes the
    Python standard library and repo-local modules, and attributes
    each remaining import to the distribution whose installed-file
    metadata lists the resolved module file, using
    _attribute_dotted_import. The attribution is unique attribution
    according to the enumerated distributions' installed-file
    metadata: it resolves a filesystem candidate through explicitly
    constructed standard FileFinder instances, it does not establish
    that Python's runtime import machinery will select that
    candidate, and it does not independently establish the
    completeness of the metadata enumeration or the authenticity,
    accuracy, currency, or completeness of the installed-file
    metadata. Package names are normalized per PEP 503 (lowercase,
    runs of "-", "_", "." replaced by "-"). Then extends the result
    with the recursive declared-dependency closure: each recorded
    distribution's declared runtime dependencies, read with
    importlib.metadata.requires(), with environment markers
    evaluated against the actual build environment, cycle
    protection, and loud failure when a declared dependency cannot
    be established. Returns a dict of normalized name to version
    string.

    Bounded dynamic imports contribute their resolved dotted module
    names as well: an installed module joins the external set through
    the same attribution as a static import, unless its exact dotted
    name was already covered by a static import; an uninstalled
    module is skipped only when every occurrence is guarded by except
    ImportError, and otherwise the run is refused.
    """
    import importlib.machinery
    import importlib.metadata
    import sys

    stdlib = getattr(sys, "stdlib_module_names", set())
    dynamic = {}
    dotted_entries = []
    for path in sorted(scope):
        sources = []
        working_path = os.path.join(repo, path)
        if os.path.isfile(working_path):
            with open(working_path, "rb") as handle:
                sources.append(handle.read())
        committed = read_tree_file(repo, revision, path)
        if committed is not None:
            sources.append(committed)
        for source in sources:
            _, dyn = absolute_top_levels(path, source)
            tree = parse_source(path, source)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        dotted_entries.append([alias.name])
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        for alias in node.names:
                            if alias.name == "*":
                                dotted_entries.append([node.module])
                            else:
                                dotted_entries.append(
                                    [node.module + "." + alias.name,
                                     node.module])
            for name, guarded in dyn.items():
                top = name.split(".")[0]
                if top in stdlib:
                    continue
                # Repo-local if the top-level package or the full
                # dotted module resolves to a file in the scope.
                if any(candidate in scope
                       for candidate in dotted_to_paths(top)):
                    continue
                if any(candidate in scope
                       for candidate in dotted_to_paths(name)):
                    continue
                if name in dynamic:
                    dynamic[name] = dynamic[name] and guarded
                else:
                    dynamic[name] = guarded
    # Snapshot the search paths once for this run: the sys.path list
    # is copied first, then the working directory is captured at the
    # same point, before any normalization. Non-string entries are
    # ignored, an empty-string entry is resolved to the captured
    # working directory, every relative entry is resolved against
    # that captured directory, accepted entries are converted to
    # absolute paths, and only existing directories are kept. These
    # fixed paths are used throughout the run.
    sys_path_snapshot = list(sys.path)
    captured_cwd = os.getcwd()
    search_paths = []
    for entry in sys_path_snapshot:
        if not isinstance(entry, str):
            continue
        if entry == "":
            entry = captured_cwd
        elif not os.path.isabs(entry):
            entry = os.path.join(captured_cwd, entry)
        entry = os.path.abspath(entry)
        if entry not in search_paths and os.path.isdir(entry):
            search_paths.append(entry)
    loader_details = (
        (importlib.machinery.ExtensionFileLoader,
         importlib.machinery.EXTENSION_SUFFIXES),
        (importlib.machinery.SourceFileLoader,
         importlib.machinery.SOURCE_SUFFIXES),
        (importlib.machinery.SourcelessFileLoader,
         importlib.machinery.BYTECODE_SUFFIXES),
    )
    finders = {}
    for directory in search_paths:
        finders[directory] = importlib.machinery.FileFinder(
            directory, *loader_details)
    # Build the metadata index once for this run: every
    # distribution returned by the successful installed-distribution
    # metadata enumeration, with its name, version, located
    # installed files, or its UNKNOWN status and reason when its
    # file metadata cannot be read. The index never turns UNKNOWN
    # into EXCLUDED.
    try:
        enumerated = list(importlib.metadata.distributions())
    except Exception as error:
        fail("cannot enumerate installed distributions: %s: %s. The "
             "environment cannot be captured exactly."
             % (type(error).__name__, error))
    metadata_index = []
    for dist in enumerated:
        try:
            raw_name = dist.metadata["Name"]
        except Exception as error:
            metadata_index.append((None, None, None,
                                   "distribution identity cannot be "
                                   "read (%s: %s)"
                                   % (type(error).__name__, error)))
            continue
        if raw_name is None:
            metadata_index.append((None, None, None,
                                   "distribution identity cannot be "
                                   "read (no recorded name)"))
            continue
        try:
            version = dist.version
        except Exception as error:
            metadata_index.append((raw_name, None, None,
                                   "recorded version cannot be read "
                                   "(%s: %s)"
                                   % (type(error).__name__, error)))
            continue
        if version is None:
            metadata_index.append((raw_name, None, None,
                                   "no recorded version"))
            continue
        try:
            files = dist.files
            if files is None:
                raise ValueError("no usable file metadata (no RECORD)")
            located = [str(dist.locate_file(entry)) for entry in files]
        except Exception as error:
            metadata_index.append((raw_name, version, None,
                                   "installed-file metadata cannot be "
                                   "read (%s: %s)"
                                   % (type(error).__name__, error)))
            continue
        metadata_index.append((raw_name, version, located, None))
    # Attribute every external static import through the same
    # filesystem-candidate attribution. A dotted entry is one
    # import statement: for `import a.b` the candidate is ["a.b"];
    # for `from a import b` the candidates are ["a.b", "a"], longest
    # first, because b may be a submodule or an attribute of a.
    dependencies = {}
    seen_entries = set()
    for candidates in dotted_entries:
        top = candidates[0].split(".")[0]
        if top in stdlib:
            continue
        if any(candidate in scope
               for candidate in dotted_to_paths(top)):
            continue
        if any(candidate in scope
               for candidate in dotted_to_paths(candidates[0])):
            continue
        entry_key = tuple(candidates)
        if entry_key in seen_entries:
            continue
        seen_entries.add(entry_key)
        normalized, version = _attribute_dotted_import(
            candidates, search_paths, finders, metadata_index)
        dependencies[normalized] = version
    # Dotted names the static imports already attribute: the longest
    # candidate of each static entry. A dynamic import is skipped
    # only when its exact dotted name is in this set, not merely
    # because another import shares its top-level package.
    covered = {candidates[0] for candidates in dotted_entries}
    # Resolve dynamically imported modules by their full dotted
    # names. An installed module joins the external set and is
    # attributed through the same filesystem-candidate attribution
    # as a static import, except when its exact dotted name was
    # already covered by a static import. An uninstalled module is
    # skipped only when every occurrence is guarded by except
    # ImportError; otherwise the run is refused, because the import
    # is effectively required.
    for name in sorted(dynamic):
        if name in covered:
            continue
        resolved = _attribute_dotted_import(
            [name], search_paths, finders, metadata_index,
            allow_unresolved=True)
        if resolved is None:
            if dynamic[name]:
                continue
            fail("dynamically imported module %r is not installed and "
                 "the import is not guarded by except ImportError, so "
                 "the dependency inventory cannot be guaranteed "
                 "complete. Guard the import with except ImportError "
                 "and run again." % name)
        normalized, version = resolved
        dependencies[normalized] = version
    return _recursive_dependency_closure(dependencies)


def tag_name(revision):
    return "manifest/%s" % revision


def tag_ref(revision):
    return "refs/tags/%s" % tag_name(revision)


def read_manifest_from_commit(repo, commit, revision):
    """Return the parsed manifest dict from a commit's tree, or None."""
    raw = read_tree_file(repo, commit,
                         "%s/%s.json" % (MANIFEST_DIR, revision))
    if raw is None:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        fail("manifest at commit %s is not valid JSON; the evidence "
             "state is corrupt and requires human intervention" % commit)


def commit_changed_files(repo, commit):
    """Return the list of files changed by a commit.

    Uses git show --name-only, which for a merge commit lists the
    files from the combined diff. A merge is never a plausible
    original evidence commit (see commit_parent_count), so the exact
    combined-diff file list does not affect the recovery decision for
    merges; it matters only for non-merge commits, where it is exact.
    """
    result = run_git(repo, ["show", "--name-only", "--format=", commit])
    return [line for line in result.stdout.splitlines() if line.strip()]


def commit_parent_count(repo, commit):
    """Return the number of parents of a commit.

    Uses git rev-list --parents, whose output is the commit SHA
    followed by one SHA per parent. A normal commit has exactly one
    parent; a merge has two or more; a root commit has none.
    """
    result = run_git(repo, ["rev-list", "--parents", "-n", "1", commit])
    parts = result.stdout.split()
    return len(parts) - 1


def verify_remote_tag(repo, remote, revision, evidence_commit):
    """Verify the remote tag resolves to the expected evidence commit.

    Uses git ls-remote and compares the peeled reference
    (refs/tags/manifest/<revision>^{}) with the evidence commit SHA.
    A mismatch, a missing peeled reference, or a failed ls-remote
    call is a refusal: the local evidence exists and may be
    published, but remote state is unconfirmed, so the release must
    not be reported as complete.
    """
    result = run_git(repo, ["ls-remote", remote, tag_ref(revision),
                            tag_ref(revision) + "^{}"], check=False)
    if result.returncode != 0:
        fail("could not verify the remote tag after pushing: git "
             "ls-remote failed for %s. The local evidence commit %s "
             "exists and may be published, but remote state is "
             "unconfirmed. Verify with the Step 4 checks before "
             "treating the release as complete; human investigation "
             "is required." % (remote, evidence_commit))
    peeled = None
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == tag_ref(revision) + "^{}":
            peeled = parts[0]
    if peeled != evidence_commit:
        fail("remote tag %s does not resolve to the expected evidence "
             "commit %s (remote peeled reference is %s). The local "
             "evidence exists and may be published, but remote state "
             "is unconfirmed. Verify with the Step 4 checks before "
             "treating the release as complete; human investigation "
             "is required."
             % (tag_ref(revision), evidence_commit, peeled))


def verify_remote_branch(repo, remote, branch, evidence_commit):
    """Verify the remote branch contains the evidence commit.

    Reads the remote branch SHA with git ls-remote and checks that
    the evidence commit is an ancestor of it. A missing remote
    branch, a failed ls-remote call, or a branch that does not
    contain the evidence commit is a refusal: the local evidence
    exists and may be published, but remote state is unconfirmed.
    """
    result = run_git(repo, ["ls-remote", remote,
                            "refs/heads/" + branch], check=False)
    if result.returncode != 0:
        fail("could not verify the remote branch after pushing: git "
             "ls-remote failed for %s. The local evidence commit %s "
             "exists and may be published, but remote state is "
             "unconfirmed. Verify with the Step 4 checks before "
             "treating the release as complete; human investigation "
             "is required." % (remote, evidence_commit))
    lines = [line.split() for line in result.stdout.splitlines()
             if line.strip()]
    if not lines:
        fail("remote branch %s does not exist on %s after pushing. "
             "The local evidence commit %s exists and may be "
             "published, but remote state is unconfirmed. Verify with "
             "the Step 4 checks before treating the release as "
             "complete; human investigation is required."
             % (branch, remote, evidence_commit))
    remote_sha = lines[0][0]
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              evidence_commit, remote_sha], check=False)
    if ancestor.returncode != 0:
        fail("remote branch %s on %s does not contain the evidence "
             "commit %s. The local evidence exists and may be "
             "published, but remote state is unconfirmed. Verify with "
             "the Step 4 checks before treating the release as "
             "complete; human investigation is required."
             % (branch, remote, evidence_commit))


def remote_branch_sha(repo, remote, branch):
    """Return the SHA of the live remote branch, or fail.

    Uses git ls-remote against the remote itself, so the result
    reflects the live remote state, not a possibly stale local
    remote-tracking ref. A failed ls-remote call or a branch that
    does not exist on the remote is a refusal: the publication scope
    cannot be established safely.
    """
    result = run_git(repo, ["ls-remote", remote,
                            "refs/heads/" + branch], check=False)
    if result.returncode != 0:
        fail("could not establish the live remote state of branch %s "
             "on %s: git ls-remote failed. The publication scope "
             "cannot be determined safely, so the script refuses "
             "rather than risk publishing more than the evidence "
             "commit. Human investigation is required."
             % (branch, remote))
    lines = [line.split() for line in result.stdout.splitlines()
             if line.strip()]
    if not lines:
        fail("branch %s does not exist on remote %s. A first push of "
             "a branch is not a release action; the release branch "
             "must already exist on the remote. Human decision is "
             "required." % (branch, remote))
    return lines[0][0]


def check_branch_push_scope(repo, remote, branch, evidence_commit):
    """Verify a branch push would publish only the evidence commit.

    Returns the live remote branch SHA captured by this check. The
    caller must pass that SHA to the push as the expected value of a
    --force-with-lease, so the push is rejected if the remote branch
    moved between this check and the push.

    Five conditions, all against the same live remote SHA captured
    once:
    (1) capture the live remote branch SHA (git ls-remote);
    (2) that SHA must be an ancestor of the local HEAD. Without this
    check a divergent remote can pass the ahead-set check: the ahead
    set computed from a divergent remote SHA can still be exactly
    the evidence commit, and a lease push would then force-update
    the branch and discard the remote-only commit. Divergence is a
    refusal before any push, and before the ahead-set result is
    trusted;
    (3) the ahead set from the live remote SHA must contain only the
    evidence commit (an empty ahead set, already published, is
    allowed);
    (4) the push uses --force-with-lease=<branch>:<sha> with the
    captured SHA (done by the caller);
    (5) the resulting remote branch state is verified after the push
    (verify_remote_branch).

    A stale tracking ref can underestimate what a branch push will
    publish: if the remote has been rewound since the last fetch,
    the tracking ref still points at the newer commit and the ahead
    set computed from it is too small. The ahead set is computed
    from the live remote SHA, so a remote rewind makes it
    conservatively larger, which is the safe direction. If the
    remote branch does not exist, a first push of a branch is not a
    release action and the script refuses. If the commits ahead of
    the live remote branch include any commit other than the
    evidence commit, the push would publish unrelated local history
    and the script refuses. An empty ahead set (already published)
    is allowed.
    """
    remote_sha = remote_branch_sha(repo, remote, branch)
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              remote_sha, "HEAD"], check=False)
    if ancestor.returncode != 0:
        fail("the live remote branch %s on %s is at %s, which is not an "
             "ancestor of the local HEAD. The remote branch is "
             "divergent: it contains at least one commit the local "
             "branch does not. A lease push from this state would "
             "force-update the branch and discard the remote-only "
             "commit(s). Refusing before any push. Human "
             "intervention is required."
             % (branch, remote, remote_sha))
    result = run_git(repo, ["log", "%s..HEAD" % remote_sha,
                            "--format=%H"], check=False)
    if result.returncode != 0:
        fail("could not compute the commits ahead of the live remote "
             "branch %s on %s: git log failed. The publication scope "
             "cannot be determined safely, so the script refuses "
             "rather than risk publishing more than the evidence "
             "commit. Human investigation is required."
             % (branch, remote))
    commits = [line.strip() for line in result.stdout.splitlines()
               if line.strip()]
    extra = [c for c in commits if c != evidence_commit]
    if extra:
        fail("the branch push would publish %d commit(s) other than "
             "the evidence commit %s: %s. Unrelated local commits "
             "must not be published as part of a release. Human "
             "investigation is required."
             % (len(extra), evidence_commit, ", ".join(extra)))
    return remote_sha


def _remote_rejection_reason(stderr):
    """Extract the remote's reason from a failed push's stderr.

    Returns the remote's own lines (the "remote: " output and the
    "[remote rejected]" line), joined for the refusal message. If no
    such lines are present, returns the stripped stderr.
    """
    lines = []
    for line in stderr.splitlines():
        stripped = line.strip()
        if stripped.startswith("remote:"):
            lines.append(stripped[len("remote:"):].strip())
        elif "[remote rejected]" in stripped:
            lines.append(stripped)
    if lines:
        return "; ".join(lines)
    return stderr.strip()


def recheck_remote_branch_after_push_failure(repo, remote, branch,
                                             evidence_commit):
    """Re-check the live remote branch state after a push failure.

    Returns (state, tip_sha). Fetches the branch tip (a read-only
    remote read; it updates the local remote-tracking ref and
    publishes nothing), records the observed tip SHA, and establishes
    ancestry of the evidence commit against that freshly fetched tip
    at the time of observation with git merge-base --is-ancestor; it
    never relies on a stale remote-tracking ref. Exit status 0 is
    ancestry (Confirmed present); exit status 1 is not an ancestor
    (Not currently present); any other nonzero status or execution
    error is Unknown. A failed re-check (the fetch or the tip read
    cannot establish the remote state) is Unknown, and tip_sha is
    None. This function never raises: a failed re-check is a result,
    not a refusal.
    """
    fetch = run_git(repo, ["fetch", remote, branch], check=False)
    if fetch.returncode != 0:
        return "Unknown", None
    tip = run_git(repo, ["rev-parse", "--verify",
                         "refs/remotes/%s/%s" % (remote, branch)],
                  check=False)
    if tip.returncode != 0:
        return "Unknown", None
    tip_sha = tip.stdout.strip()
    if not is_valid_revision(tip_sha):
        return "Unknown", None
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              evidence_commit, tip_sha], check=False)
    if ancestor.returncode == 0:
        return "Confirmed present", tip_sha
    if ancestor.returncode == 1:
        return "Not currently present", tip_sha
    return "Unknown", tip_sha


def recheck_remote_tag_after_push_failure(repo, remote, revision,
                                          evidence_commit):
    """Re-check the live remote tag state after a tag push failure.

    Returns (state, resolved). Reads the remote tag with git
    ls-remote. The resolved commit is the peeled reference for an
    annotated tag, or the plain reference for a lightweight tag. If
    it equals the evidence commit, Confirmed present. If the tag does
    not resolve to the evidence commit, Not currently present. If the
    re-check fails, the output cannot be parsed, or the resolved
    commit cannot be established, Unknown, and resolved is None.
    This function never raises: a failed re-check is a result, not a
    refusal.
    """
    result = run_git(repo, ["ls-remote", remote, tag_ref(revision),
                            tag_ref(revision) + "^{}"], check=False)
    if result.returncode != 0:
        return "Unknown", None
    plain = None
    peeled = None
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            return "Unknown", None
        sha, ref = parts
        if not is_valid_revision(sha):
            return "Unknown", None
        if ref == tag_ref(revision):
            plain = sha
        elif ref == tag_ref(revision) + "^{}":
            peeled = sha
        else:
            return "Unknown", None
    resolved = peeled if peeled is not None else plain
    if resolved is None:
        return "Not currently present", None
    if resolved == evidence_commit:
        return "Confirmed present", resolved
    return "Not currently present", resolved


def push_branch_with_lease(repo, remote, branch, expected_sha,
                           evidence_commit):
    """Push the branch with an explicit expected-value lease.

    The lease is a compare-and-swap on the remote branch: the push
    succeeds only if the remote branch is still at expected_sha, the
    SHA captured by check_branch_push_scope. If the remote moved
    between the check and the push, git rejects the push with
    "stale info" and nothing is published. A lease rejection is a
    distinct refusal: the local evidence commit and tag are
    retained, nothing was published, and human investigation is
    required.

    On any other push failure, the live remote state is re-checked
    before reporting, and the outcome is reported as one of four
    states: Confirmed present (the re-check establishes the evidence
    commit is on the remote branch), Not currently present (the
    re-check establishes it is not currently there; the historical
    outcome is uncertain), Unknown (the re-check could not establish
    the state), or Confirmed rejected (the remote response reliably
    establishes rejection before acceptance). The script never
    reports that nothing was published merely because the evidence
    is absent during the re-check.
    """
    result = run_git(repo, ["push", remote,
                            "--force-with-lease=%s:%s"
                            % (branch, expected_sha),
                            branch], check=False)
    if result.returncode != 0:
        # A lease rejection surfaces in two forms, depending on the
        # remote state: "stale info" when the remote moved to a
        # related commit, and "cannot lock ref ... but expected ..."
        # when it moved to an unrelated commit. Both mean the remote
        # branch moved since the scope check; in neither case was
        # anything published. This is a reliably recognized
        # pre-acceptance rejection: it reports Confirmed rejected
        # and does not proceed to the re-check.
        if "stale info" in result.stderr or \
                "but expected" in result.stderr:
            detail = "stale info" if "stale info" in result.stderr \
                else "remote ref lock (expected value mismatch)"
            fail("Confirmed rejected: the branch push was rejected by "
                 "the remote: the lease expected branch %s on %s to be "
                 "at %s, but the remote branch moved since the scope "
                 "check (%s). Nothing was published; the local evidence "
                 "commit and tag are retained. Human investigation is "
                 "required."
                 % (branch, remote, expected_sha, detail))
        # A pre-receive hook decline is the second reliably recognized
        # pre-acceptance rejection. It reports Confirmed rejected
        # with the remote's reason and does not proceed to the
        # re-check. A nonzero exit code or an absent remote ref alone
        # never establishes rejection.
        if "[remote rejected]" in result.stderr and \
                "(pre-receive hook declined)" in result.stderr:
            reason = _remote_rejection_reason(result.stderr)
            fail("Confirmed rejected: the branch push to %s was declined "
                 "by the remote before acceptance (pre-receive hook "
                 "declined): %s. The local evidence commit and tag are "
                 "retained. Human investigation is required."
                 % (remote, reason))
        state, tip_sha = recheck_remote_branch_after_push_failure(
            repo, remote, branch, evidence_commit)
        if state == "Confirmed present":
            fail("the branch push to %s failed, but the re-check "
                 "establishes the publication outcome is Confirmed "
                 "present: the live remote branch %s is now at %s and "
                 "contains the evidence commit %s. The push result was "
                 "not clean, so the run is refused; the local evidence "
                 "commit and tag are retained. Human investigation is "
                 "required."
                 % (remote, branch, tip_sha, evidence_commit))
        if state == "Not currently present":
            fail("the branch push to %s failed. The re-check establishes "
                 "the publication outcome is Not currently present: the "
                 "live remote branch %s is now at %s and does not "
                 "currently contain the evidence commit %s, and the "
                 "historical outcome is uncertain. The local evidence "
                 "commit and tag are retained. Human investigation is "
                 "required."
                 % (remote, branch, tip_sha, evidence_commit))
        fail("the branch push to %s failed and the remote re-check "
             "could not establish the remote state (Unknown). The "
             "publication outcome is unknown. The local evidence "
             "commit and tag are retained. Human investigation is "
             "required." % remote)


def remote_tag_state(repo, remote, revision):
    """Return the remote tag state as (plain, peeled).

    plain is the SHA the plain tag reference points at, or None if
    the reference is absent. peeled is the SHA the peeled reference
    (tag^{}) resolves to, or None if the tag is lightweight or
    absent. Both are read with git ls-remote, which does not modify
    the remote.
    """
    result = run_git(repo, ["ls-remote", remote, tag_ref(revision),
                            tag_ref(revision) + "^{}"], check=False)
    if result.returncode != 0:
        fail("could not check the remote tag state: git ls-remote "
             "failed for %s. Human investigation is required." % remote)
    plain = None
    peeled = None
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        if parts[1] == tag_ref(revision):
            plain = parts[0]
        elif parts[1] == tag_ref(revision) + "^{}":
            peeled = parts[0]
    return plain, peeled


def check_remote_tag_preflight(repo, remote, revision, evidence_commit):
    """Check the remote tag state before publishing the branch.

    Returns True if the remote tag already resolves to the evidence
    commit (already published), False if the remote tag is absent.
    Refuses if the remote tag exists pointing elsewhere, or is a
    lightweight tag. This is a preflight, not an atomic guarantee:
    it narrows the window between the check and the publication, but
    the remote tag could still change after this check and before
    the push; push_tag_if_needed re-checks immediately before
    pushing, and the post-push verification detects a violation.
    """
    plain, peeled = remote_tag_state(repo, remote, revision)
    if peeled == evidence_commit:
        return True
    if peeled is not None:
        fail("the remote tag %s already exists but resolves to %s, "
             "not the evidence commit %s. Refusing to overwrite it "
             "through a push. Human intervention is required."
             % (tag_ref(revision), peeled, evidence_commit))
    if plain is not None:
        if plain == evidence_commit:
            fail("the remote tag %s is a lightweight tag pointing at "
                 "the evidence commit %s. A lightweight tag cannot be "
                 "replaced through a push, and the governed tag must "
                 "be annotated. Human intervention is required."
                 % (tag_ref(revision), evidence_commit))
        fail("the remote tag %s already exists but points at %s, not "
             "the evidence commit %s. Refusing to overwrite it "
             "through a push. Human intervention is required."
             % (tag_ref(revision), plain, evidence_commit))
    return False


def push_tag_if_needed(repo, remote, revision, evidence_commit):
    """Push the governed tag unless the remote already has it.

    The remote tag is identified by its peeled reference. If the
    remote tag already resolves to the evidence commit, the tag is
    already published and the push is skipped: a locally recreated
    tag is a different tag object (different message and timestamp)
    even when it points at the same commit, and pushing it would be
    rejected as an update. If the remote tag points at a different
    commit, or is a lightweight tag, that is conflicting evidence
    and the script refuses rather than overwriting it. Otherwise
    the tag is absent from the remote and is pushed.
    Returns True if the tag was pushed, False if it was already
    published.

    On a push failure, the live remote tag state is re-checked
    before reporting, and the outcome is reported as one of four
    states: Confirmed present, Not currently present, Unknown, or
    Confirmed rejected (a pre-receive hook decline, the only
    reliably recognized pre-acceptance rejection for a tag push).
    The script never reports the tag as unpublished merely because
    the push returned nonzero.
    """
    if check_remote_tag_preflight(repo, remote, revision,
                                  evidence_commit):
        return False
    result = run_git(repo, ["push", remote, tag_ref(revision)],
                     check=False)
    if result.returncode != 0:
        if "[remote rejected]" in result.stderr and \
                "(pre-receive hook declined)" in result.stderr:
            reason = _remote_rejection_reason(result.stderr)
            fail("Confirmed rejected: the tag push to %s was declined "
                 "by the remote before acceptance (pre-receive hook "
                 "declined): %s. The local evidence commit and tag are "
                 "retained. Human investigation is required."
                 % (remote, reason))
        state, resolved = recheck_remote_tag_after_push_failure(
            repo, remote, revision, evidence_commit)
        if state == "Confirmed present":
            fail("the tag push to %s failed, but the re-check establishes "
                 "the publication outcome is Confirmed present: the "
                 "remote tag %s resolves to the evidence commit %s. "
                 "The push result was not clean, so the run is refused; "
                 "the local evidence commit and tag are retained. Human "
                 "investigation is required."
                 % (remote, tag_ref(revision), evidence_commit))
        if state == "Not currently present":
            fail("the tag push to %s failed. The re-check establishes "
                 "the publication outcome is Not currently present: the "
                 "remote tag %s does not currently resolve to the "
                 "evidence commit %s, and the historical outcome is "
                 "uncertain. The local evidence commit and tag are "
                 "retained. Human investigation is required."
                 % (remote, tag_ref(revision), evidence_commit))
        fail("the tag push to %s failed and the remote re-check could "
             "not establish the remote tag state (Unknown). The "
             "publication outcome is unknown. The local evidence "
             "commit and tag are retained. Human investigation is "
             "required." % remote)
    return True


def check_remote_branch_for_dry_run(repo, remote, branch):
    """Check the live remote branch state for a dry run.

    The evidence commit does not exist yet, so the full scope check
    cannot run: it needs an evidence commit to compare the ahead set
    against. What can be checked is the remote state a real run
    would encounter: the live remote branch SHA must be an ancestor
    of HEAD (otherwise the real run would refuse as divergent), and
    the ahead set from the live remote SHA to HEAD must be empty
    (otherwise the real run would refuse, because those commits are
    not the evidence commit). Returns the live remote SHA.
    """
    remote_sha = remote_branch_sha(repo, remote, branch)
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              remote_sha, "HEAD"], check=False)
    if ancestor.returncode != 0:
        fail("the live remote branch %s on %s is at %s, which is not an "
             "ancestor of the local HEAD. The remote branch is "
             "divergent. A real run would refuse before any push. "
             "Human intervention is required."
             % (branch, remote, remote_sha))
    result = run_git(repo, ["log", "%s..HEAD" % remote_sha,
                            "--format=%H"], check=False)
    if result.returncode != 0:
        fail("could not compute the commits ahead of the live remote "
             "branch %s on %s: git log failed. The remote state cannot "
             "be determined safely, so the dry run refuses rather than "
             "report that a real run would succeed. Human "
             "investigation is required." % (branch, remote))
    commits = [line.strip() for line in result.stdout.splitlines()
               if line.strip()]
    if commits:
        fail("the branch push would publish %d commit(s) other than "
             "the evidence commit: %s. A real run would refuse before "
             "pushing, because the ahead set must contain only the "
             "evidence commit. Human investigation is required."
             % (len(commits), ", ".join(commits)))
    return remote_sha


def check_remote_tag_absent_for_dry_run(repo, remote, revision):
    """Check the remote tag is absent, for a dry run.

    The evidence commit does not exist yet, so the remote tag cannot
    resolve to it. If the remote tag exists at all, a real run would
    refuse at the tag preflight. Refuses in that case.
    """
    plain, peeled = remote_tag_state(repo, remote, revision)
    if peeled is not None:
        fail("the remote tag %s already exists and resolves to %s. A "
             "real run would refuse at the tag preflight rather than "
             "overwrite it. Human intervention is required."
             % (tag_ref(revision), peeled))
    if plain is not None:
        fail("the remote tag %s already exists (a lightweight tag "
             "pointing at %s). A real run would refuse at the tag "
             "preflight. Human intervention is required."
             % (tag_ref(revision), plain))


def recheck_remote_contains(repo, remote, branch, commit, revision):
    """Re-check, immediately before the recovery tag push, that the
    live remote branch still contains the evidence commit.

    This narrows the race window between the first containment check
    and the tag push; it does not eliminate it. A tag cannot be
    leased, because it is new: there is no existing remote value to
    compare against. If the remote branch moved since the first
    check, the tag exists locally but is not published, and the
    script refuses.
    """
    remote_sha = remote_branch_sha(repo, remote, branch)
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              commit, remote_sha], check=False)
    if ancestor.returncode != 0:
        fail("the live remote branch %s on %s moved since the first "
             "containment check: it is now at %s and no longer "
             "contains evidence commit %s. The governed tag %s was "
             "created locally but has NOT been pushed. Refusing to "
             "publish the tag. Human investigation is required."
             % (branch, remote, remote_sha, commit, tag_ref(revision)))


def verify_remote_contains_after_tag_push(repo, remote, branch, commit,
                                          revision):
    """Verify the remote branch still contains the evidence commit
    after the recovery tag push.

    Detection, not prevention: the tag is already published at this
    point. If the remote branch no longer contains the commit, the
    release is not in the governed state, even though the tag
    exists. This is a distinct failure, never success.
    """
    remote_sha = remote_branch_sha(repo, remote, branch)
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              commit, remote_sha], check=False)
    if ancestor.returncode != 0:
        fail("POST-PUBLICATION VIOLATION: the governed tag %s was "
             "pushed to %s pointing at evidence commit %s, but the "
             "remote branch %s on %s is now at %s and no longer "
             "contains that commit. This is NOT a successful "
             "recovery. The evidence commit is not contained in the "
             "release branch history. "
             "Tag protection (Restrict deletions and Restrict "
             "updates) prevents deleting or moving the tag through a "
             "push; correction requires a bypass (Ryan, if he is the "
             "bypass actor) or a GitHub settings change. Human "
             "intervention is required."
             % (tag_ref(revision), remote, commit, branch, remote,
                remote_sha))


def looks_like_evidence_commit(repo, revision):
    """Return True if the revision appears to be an evidence commit.

    An evidence commit is identified by its message ("Add build
    manifest for evaluator revision ...") and by changing exactly one
    file, a manifest under governance/build_manifests/. Such a commit
    is a record of evidence about an evaluator revision, not an
    evaluator revision itself, so it must not be used as the revision
    for a new manifest. After a successful run, HEAD is the evidence
    commit; a bare re-run without --revision would otherwise record a
    manifest for the evidence commit, which is meaningless evidence.
    """
    result = run_git(repo, ["log", "-1", "--format=%s", revision])
    message = result.stdout.strip()
    if not message.startswith("Add build manifest for evaluator "
                              "revision "):
        return False
    changed = commit_changed_files(repo, revision)
    return (len(changed) == 1
            and changed[0].startswith(MANIFEST_DIR + "/")
            and changed[0].endswith(".json"))


def find_prior_evidence(repo, revision):
    """Find commits containing a manifest for this revision.

    Returns a list of commit SHAs, from all refs. An empty list means
    no commit reachable from any ref contains the manifest path. A
    commit is listed when the manifest path changed in it, which
    includes commits that deleted the manifest; such a commit has no
    manifest in its tree and is skipped by the recovery logic.
    """
    result = run_git(repo, ["log", "--all", "--reverse", "--format=%H",
                            "--", "%s/%s.json" % (MANIFEST_DIR, revision)])
    return [commit.strip() for commit in result.stdout.splitlines()
            if commit.strip()]


def verify_recovery_candidate(repo, revision, candidate, manifest,
                              manifest_path, remote, branch, confirmation):
    """Re-verify a recovery candidate from scratch before restoring.

    The confirmation flag must name the freshly verified candidate.
    Checks, in order: the flag names the candidate; the candidate's
    manifest content equals the captured environment; the candidate
    changes exactly the manifest file; the candidate has exactly one
    parent; the candidate is contained in the live remote branch;
    the remote tag preflight passes. Any failure refuses and creates
    no tag. Returns the live remote branch SHA.
    """
    if confirmation != candidate:
        fail("the confirmation flag --confirm-tag-restore %s does not "
             "name the verified recovery candidate %s. Refusing to "
             "restore the tag. No tag was created."
             % (confirmation, candidate))
    existing = read_manifest_from_commit(repo, candidate, revision)
    if existing != manifest:
        fail("the recovery candidate %s no longer matches the captured "
             "environment on re-verification. Refusing to restore the "
             "tag. No tag was created." % candidate)
    changed = commit_changed_files(repo, candidate)
    parents = commit_parent_count(repo, candidate)
    if changed != [manifest_path] or parents != 1:
        fail("the recovery candidate %s is no longer a valid evidence "
             "commit on re-verification (its change is not exactly the "
             "manifest file, or it is a merge). Refusing to restore "
             "the tag. No tag was created." % candidate)
    remote_sha = remote_branch_sha(repo, remote, branch)
    ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                              candidate, remote_sha], check=False)
    if ancestor.returncode != 0:
        fail("the recovery candidate %s is not contained in the live "
             "remote branch %s on %s (now at %s). Refusing to restore "
             "the tag. No tag was created."
             % (candidate, branch, remote, remote_sha))
    check_remote_tag_preflight(repo, remote, revision, candidate)
    return remote_sha


def print_restore_report(revision, candidate, confirmation, remote_sha,
                         result):
    """Print the restore report recording a tag restoration.

    result is "local-only" (the tag was created locally and not
    pushed) or "published" (the tag was created, pushed, and
    verified). The report records the candidate, the confirmation as
    given, the timestamp, the verification results, and the final
    result, and states that the confirmation is not proof of
    historical authenticity.
    """
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    print("Restore report: governed tag %s was restored to evidence "
          "commit %s." % (tag_ref(revision), candidate))
    print("  Confirmation: --confirm-tag-restore %s" % confirmation)
    print("  Timestamp: %s" % timestamp)
    print("  Verification: the candidate's manifest content equals the "
          "captured environment exactly; the candidate changes exactly "
          "the manifest file and has exactly one parent; the candidate "
          "is contained in the live remote branch (observed at %s); "
          "the remote tag preflight passed." % remote_sha)
    if result == "local-only":
        print("  Result: local-only. The tag was created locally and "
              "was NOT pushed.")
    else:
        print("  Result: published. The tag was created, pushed, and "
              "verified.")
    print("  The operator confirmed the restoration. This confirmation "
          "is not proof of historical authenticity.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Create a Vigil build/environment manifest and its "
                    "governed evidence.")
    parser.add_argument("--repo", default=".",
                        help="Repository root (default: current directory)")
    parser.add_argument("--revision", default=None,
                        help="Evaluator revision, full 40-char SHA-1 "
                             "(default: HEAD)")
    parser.add_argument("--evaluator-version", default=None,
                        help="evaluator_version constant; default is to "
                             "read EVALUATOR_VERSION from "
                             "bot_engine/routing_policy.py")
    parser.add_argument("--runtime-assumption", action="append",
                        default=[], dest="runtime_assumptions",
                        help="An extra runtime assumption statement "
                             "(repeatable)")
    parser.add_argument("--remote", default="origin",
                        help="Git remote for the push (default: origin)")
    parser.add_argument("--release-branch", default="main",
                        help="Expected release branch (default: main). "
                             "The script refuses if the current branch "
                             "is not the release branch.")
    parser.add_argument("--no-push", action="store_true",
                        help="Create the evidence commit and tag locally "
                             "but do not push. To publish them, run the "
                             "script again without --no-push; publication "
                             "always goes through the script's guarded path")
    parser.add_argument("--dry-run", action="store_true",
                        help="Perform every check, including the read-only "
                             "remote checks (live remote branch state and "
                             "remote tag state), and print the manifest and "
                             "the actions that would be taken, but write, "
                             "commit, tag, and push nothing")
    parser.add_argument("--confirm-tag-restore", default=None,
                        metavar="SHA",
                        help="Confirm restoring the governed tag to the "
                             "named evidence commit (the single plausible "
                             "original evidence commit). Only valid in the "
                             "recovery path, when the governed tag is "
                             "missing. The script re-verifies the "
                             "candidate from scratch before restoring; if "
                             "the flag names a different commit, or any "
                             "re-verification fails, the script refuses.")
    args = parser.parse_args(argv)
    repo = os.path.abspath(args.repo)

    try:
        # The repository must be a Git repository.
        result = run_git(repo, ["rev-parse", "--git-dir"], check=False)
        if result.returncode != 0:
            fail("%s is not a Git repository" % repo)

        # Resolve the evaluator revision.
        if args.revision:
            revision = args.revision.strip()
        else:
            result = run_git(repo, ["rev-parse", "HEAD"])
            revision = result.stdout.strip()
        revision = resolve_revision_to_commit(repo, revision)
        branch = current_branch(repo)
        if branch != args.release_branch:
            fail("current branch is %r, not the release branch %r. The "
                 "release must be made from the release branch. Check "
                 "out the release branch and run again."
                 % (branch, args.release_branch))
        if looks_like_evidence_commit(repo, revision):
            fail("revision %s appears to be an evidence commit (its "
                 "message and its single changed file are a build "
                 "manifest), not an evaluator revision. A manifest "
                 "cannot be recorded for an evidence commit. Pass "
                 "--revision with the evaluator revision and run again. "
                 "Do not check out the evaluator revision instead: if "
                 "the remote branch already contains the evidence "
                 "commit, a run from the evaluator revision refuses at "
                 "the branch scope check, because the remote branch is "
                 "not an ancestor of that checkout." % revision)
        print("Evaluator revision: %s" % revision)
        print("Branch: %s" % branch)

        # Verify the evaluator source state before creating evidence.
        scope = evaluator_source_scope(repo, revision)
        print("Evaluator source scope: %d file(s): %s"
              % (len(scope), ", ".join(sorted(scope))))
        differences = check_source_state(repo, revision, scope)
        if differences:
            fail("the working tree is not clean for the evaluator source "
                 "scope relative to revision %s; canonical evidence "
                 "cannot be created for source that is not the recorded "
                 "revision. Differences:\n- %s\nCommit or discard these "
                 "changes, or record a different revision, and run again."
                 % (revision, "\n- ".join(differences)))
        print("Evaluator source state verified: working tree matches "
              "revision %s for the whole scope." % revision)

        # Capture the environment at build time.
        import platform
        python_version = "%d.%d" % (sys.version_info.major,
                                    sys.version_info.minor)
        dependencies = external_dependencies(repo, revision, scope)
        module_version = read_evaluator_version(repo, revision, scope)
        if args.evaluator_version and module_version and \
                args.evaluator_version != module_version:
            fail("evaluator_version mismatch: --evaluator-version is %r "
                 "but bot_engine/routing_policy.py defines "
                 "EVALUATOR_VERSION %r. Fix the constant or the argument "
                 "and run again."
                 % (args.evaluator_version, module_version))
        evaluator_version = module_version or args.evaluator_version
        if not evaluator_version:
            fail("evaluator_version is not defined in "
                 "bot_engine/routing_policy.py and --evaluator-version "
                 "was not given. Set the constant or pass the argument.")
        runtime_assumptions = list(MINIMUM_RUNTIME_ASSUMPTIONS)
        for extra in args.runtime_assumptions:
            if extra not in runtime_assumptions:
                runtime_assumptions.append(extra)
        manifest = {
            "manifest_schema_version": MANIFEST_SCHEMA_VERSION,
            "python_version": python_version,
            "dependencies": dependencies,
            "evaluator_version": evaluator_version,
            "evaluator_revision": revision,
            "runtime_assumptions": runtime_assumptions,
        }
        print("Canonical environment: Python %s on %s (%s); "
              "dependencies: %s; evaluator_version: %s"
              % (python_version, platform.system(), platform.node(),
                 ", ".join("%s %s" % (k, v)
                           for k, v in sorted(dependencies.items()))
                 or "(none)", evaluator_version))

        manifest_path = "%s/%s.json" % (MANIFEST_DIR, revision)

        # Check existing evidence before writing anything. First check
        # whether the governed tag reference exists, independently of
        # whether it resolves to a commit. A reference that exists
        # but does not resolve to a commit is corrupt evidence, not a
        # missing tag; it must not enter the recovery path.
        ref_result = run_git(repo, ["rev-parse", "--verify",
                                    tag_ref(revision)], check=False)
        if ref_result.returncode == 0:
            tag_result = run_git(repo, ["rev-parse", "--verify",
                                        tag_ref(revision) + "^{commit}"],
                                 check=False)
            if tag_result.returncode != 0:
                fail("governed tag %s exists but does not resolve to a "
                     "Git commit. The evidence state is corrupt; human "
                     "intervention is required. Do not create new "
                     "evidence until the tag is investigated."
                     % tag_ref(revision))
            evidence_commit = tag_result.stdout.strip()
            # The tag must be an annotated tag, the same requirement
            # as for newly created evidence.
            tag_type = run_git(repo, ["cat-file", "-t",
                                      tag_ref(revision)])
            if tag_type.stdout.strip() != "tag":
                fail("governed tag %s is not an annotated tag (it is a "
                     "lightweight tag). The evidence state is corrupt; "
                     "human intervention is required. Do not create new "
                     "evidence until the tag is investigated."
                     % tag_ref(revision))
            existing = read_manifest_from_commit(repo, evidence_commit,
                                                 revision)
            if existing is None:
                fail("governed tag %s resolves to commit %s, but that "
                     "commit does not contain %s. The evidence state is "
                     "corrupt; human intervention is required. Do not "
                     "create new evidence until the tag is investigated."
                     % (tag_ref(revision), evidence_commit, manifest_path))
            if existing == manifest:
                # Verify the evidence commit structure the same way
                # the recovery rule does: its change must be exactly
                # the manifest file and it must have exactly one
                # parent. Matching content alone does not establish a
                # valid evidence commit.
                changed = commit_changed_files(repo, evidence_commit)
                parents = commit_parent_count(repo, evidence_commit)
                if changed != [manifest_path] or parents != 1:
                    fail("governed tag %s points at commit %s, whose "
                         "manifest matches, but the commit is not a "
                         "valid evidence commit (its change is not "
                         "exactly the manifest file, or it is a merge). "
                         "The evidence state is corrupt; human "
                         "intervention is required."
                         % (tag_ref(revision), evidence_commit))
                print("Manifest already exists at %s (evidence commit "
                      "%s)." % (tag_ref(revision), evidence_commit))
                if args.dry_run:
                    check_remote_tag_preflight(repo, args.remote,
                                               revision, evidence_commit)
                    check_branch_push_scope(repo, args.remote, branch,
                                            evidence_commit)
                    print("DRY RUN: a real run would ensure the branch "
                          "and the tag are published to %s. The remote "
                          "checks (tag preflight and branch scope check) "
                          "passed."
                          % args.remote)
                    return 0
                if args.no_push:
                    print("Push skipped (--no-push). The evidence commit "
                          "and tag exist locally but are NOT published. "
                          "To publish them, run the script again without "
                          "--no-push, from the release branch, with the "
                          "same --revision. Do not push them by hand: "
                          "publication always goes through the script's "
                          "guarded path (branch scope check, ancestry "
                          "check, lease push, tag preflight, and "
                          "post-push verification).")
                    return 0
                check_remote_tag_preflight(repo, args.remote, revision,
                                           evidence_commit)
                remote_sha = check_branch_push_scope(repo, args.remote,
                                                     branch,
                                                     evidence_commit)
                push_branch_with_lease(repo, args.remote, branch,
                                       remote_sha, evidence_commit)
                push_tag_if_needed(repo, args.remote, revision,
                                   evidence_commit)
                verify_remote_tag(repo, args.remote, revision,
                                  evidence_commit)
                verify_remote_branch(repo, args.remote, branch,
                                     evidence_commit)
                print("Published branch %s and tag %s to %s (a ref that "
                      "was already published is unchanged) and verified "
                      "the remote state."
                      % (branch, tag_ref(revision), args.remote))
                return 0
            fail("a manifest already exists for revision %s at %s, and "
                 "its content differs from the environment just captured. "
                 "Refusing to write a second, different manifest for the "
                 "same revision (one canonical environment per revision, "
                 "assessment Section 5). Human intervention is required."
                 % (revision, tag_ref(revision)))
        # The governed tag reference is genuinely absent. Do not create
        # new canonical evidence until the original evidence commit has
        # been sought.
        # A commit is a plausible original evidence commit only if all
        # of: (a) its manifest content, as parsed JSON, equals the
        # captured environment exactly; (b) its changed files are
        # exactly [manifest_path]; (c) it has exactly one parent (a
        # merge cannot be the original evidence commit, because the
        # script creates evidence commits with git commit --only, which
        # never creates a merge). Commit age is never used to resolve
        # ambiguity: identical manifest content can appear in multiple
        # commits for reasons other than the original evidence-commit
        # operation (copied, merged, or independently committed on
        # another branch).
        prior = find_prior_evidence(repo, revision)
        if prior:
            plausible = []
            for commit in prior:
                existing = read_manifest_from_commit(repo, commit,
                                                     revision)
                if existing is None:
                    # The commit does not contain the manifest in its
                    # tree (for example, a commit that deleted it). It
                    # has no content to compare; it is not evidence.
                    continue
                if existing != manifest:
                    fail("the governed tag %s is missing, but commit %s "
                         "contains a manifest for revision %s whose "
                         "content does not match the environment just "
                         "captured. Conflicting evidence exists; refusing "
                         "to create new canonical evidence or overwrite "
                         "existing evidence. Human intervention is "
                         "required."
                         % (tag_ref(revision), commit, revision))
                changed = commit_changed_files(repo, commit)
                parents = commit_parent_count(repo, commit)
                if changed == [manifest_path] and parents == 1:
                    plausible.append(commit)
            if len(plausible) == 1:
                candidate = plausible[0]
                # The tag may be restored only to evidence that is
                # already published on the release branch. Verify the
                # candidate is contained in the live remote release
                # branch before creating the tag. The recovery path
                # must not publish the branch: if the candidate is
                # not on the remote branch, restoring the tag would
                # point governed evidence at a commit the remote
                # branch does not contain. This check runs in a dry
                # run too, because it is a read-only remote check: a
                # dry run must report that a real run would refuse.
                remote_sha = remote_branch_sha(repo, args.remote, branch)
                ancestor = run_git(repo, ["merge-base", "--is-ancestor",
                                          candidate, remote_sha],
                                   check=False)
                if ancestor.returncode != 0:
                    fail("the governed tag %s is missing and commit %s "
                         "is the single plausible original evidence "
                         "commit, but it is not contained in the live "
                         "remote branch %s on %s. Restoring the tag "
                         "would point governed evidence at a commit the "
                         "remote branch does not contain, and the "
                         "recovery path must not publish the branch. "
                         "Human intervention is required."
                         % (tag_ref(revision), candidate, branch,
                            args.remote))
                if args.dry_run:
                    check_remote_tag_preflight(repo, args.remote,
                                               revision, candidate)
                    print("DRY RUN: would restore governed tag %s to "
                          "existing evidence commit %s (the single "
                          "plausible original evidence commit; manifest "
                          "matches). The remote checks (containment "
                          "check and tag preflight) passed. Restoring "
                          "the tag requires explicit human confirmation: "
                          "re-run with --confirm-tag-restore %s. The "
                          "confirmation is not proof of historical "
                          "authenticity."
                          % (tag_ref(revision), candidate, candidate))
                    return 0
                if not args.confirm_tag_restore:
                    print("Recovery report: the governed tag %s is "
                          "missing. The single plausible original "
                          "evidence commit is %s."
                          % (tag_ref(revision), candidate))
                    print("  Manifest content: the candidate's manifest, "
                          "as parsed JSON, equals the captured "
                          "environment exactly.")
                    print("  Changed files: the candidate changes exactly "
                          "%s." % manifest_path)
                    print("  Parents: the candidate has exactly one "
                          "parent.")
                    print("  Live remote branch: %s on %s is at %s; the "
                          "candidate is contained in it."
                          % (branch, args.remote, remote_sha))
                    print("  What remains uncertain: the candidate is "
                          "plausible by content and structure, not "
                          "identified as the original evidence commit by "
                          "any identity record. Identical manifest "
                          "content can appear in multiple commits, so "
                          "this is not proof of historical authenticity.")
                    print("  To restore the tag, re-run with explicit "
                          "confirmation naming this candidate: "
                          "--confirm-tag-restore %s" % candidate)
                    fail("restoring the governed tag requires explicit "
                         "human confirmation. Re-run with "
                         "--confirm-tag-restore %s naming the verified "
                         "candidate. No tag was created." % candidate)
                remote_sha = verify_recovery_candidate(
                    repo, revision, candidate, manifest, manifest_path,
                    args.remote, branch, args.confirm_tag_restore)
                run_git(repo, ["tag", "-a", tag_name(revision), "-m",
                               "Build manifest evidence for evaluator "
                               "revision %s (tag restored to existing "
                               "evidence commit)" % revision, candidate])
                if args.no_push:
                    print_restore_report(
                        revision, candidate, args.confirm_tag_restore,
                        remote_sha, "local-only")
                    print("Tag restored locally but NOT published "
                          "(--no-push). To publish it, run the script "
                          "again without --no-push, from the release "
                          "branch, with the same --revision. Do not push "
                          "it by hand: publication always goes through "
                          "the script's guarded path (tag preflight and "
                          "post-push verification).")
                    return 0
                # Re-check containment immediately before the tag
                # push: the remote branch could have moved since
                # the first check. A tag cannot be leased, because
                # it is new, so this re-check narrows the race
                # window rather than eliminating it.
                recheck_remote_contains(repo, args.remote, branch,
                                        candidate, revision)
                push_tag_if_needed(repo, args.remote, revision,
                                   candidate)
                verify_remote_tag(repo, args.remote, revision,
                                  candidate)
                # Detection, not prevention: if the remote branch
                # moved during the tag push, the tag is already
                # published pointing at a commit the branch does
                # not contain. That state is a distinct failure,
                # never success.
                verify_remote_contains_after_tag_push(
                    repo, args.remote, branch, candidate, revision)
                print_restore_report(
                    revision, candidate, args.confirm_tag_restore,
                    remote_sha, "published")
                return 0
            if len(plausible) > 1:
                fail("the governed tag %s is missing and %d commits are "
                     "plausible original evidence commits for revision %s "
                     "(%s). The original cannot be identified "
                     "unambiguously, so the tag is not restored. "
                     "Refusing to create new canonical evidence. Human "
                     "intervention is required."
                     % (tag_ref(revision), len(plausible), revision,
                        ", ".join(plausible)))
            fail("the governed tag %s is missing and prior evidence "
                 "exists for revision %s, but no commit is a plausible "
                 "original evidence commit. Commits containing the "
                 "manifest path: %s. A plausible original evidence "
                 "commit must have manifest content matching the "
                 "captured environment, change exactly the manifest "
                 "file, and have exactly one parent. Refusing to create "
                 "new canonical evidence or tag an invalid commit. "
                 "Human intervention is required."
                 % (tag_ref(revision), revision, ", ".join(prior)))
        print("No prior evidence exists for revision %s; creating the "
              "first evidence commit." % revision)

        if args.dry_run:
            check_remote_branch_for_dry_run(repo, args.remote, branch)
            check_remote_tag_absent_for_dry_run(repo, args.remote,
                                                revision)
            print("DRY RUN: would write %s with content:" % manifest_path)
            print(json.dumps(manifest, indent=2, sort_keys=True))
            print("DRY RUN: would commit it as a separate evidence "
                  "commit, create tag %s, and push the commit and the "
                  "tag to %s. The remote checks (remote branch state "
                  "and remote tag state) passed."
                  % (tag_ref(revision), args.remote))
            return 0

        # Write the manifest. The manifest is always a regular file
        # inside the repository, never a symlink, and the script never
        # writes through a symlink.
        manifest_file = os.path.join(repo, manifest_path)
        manifest_dir = os.path.dirname(manifest_file)
        # Refuse if the manifest path itself is a symlink or a
        # directory junction, or if any component of the manifest
        # directory path inside the repository is one.
        # os.path.isfile follows symlinks, so it cannot be used for
        # this check; os.path.islink and os.path.isjunction are used
        # instead. On Windows, os.path.islink returns False for a
        # directory junction (a reparse point, not a symlink), so the
        # isjunction check is required: without it the script would
        # write through a junctioned path outside the repository.
        # os.path.isjunction exists since Python 3.12. The check runs
        # before any read of the existing file, because reading
        # through a symlink or junction is itself part of the hazard.
        for component in (os.path.join(repo, "governance"),
                          manifest_dir, manifest_file):
            if os.path.islink(component):
                fail("refusing to write the manifest: %s is a symlink. "
                     "The manifest is always a regular file inside the "
                     "repository, never a symlink, and the script never "
                     "writes through a symlink. Human investigation is "
                     "required." % component)
            if os.path.isjunction(component):
                fail("refusing to write the manifest: %s is a directory "
                     "junction. The manifest is always a regular file "
                     "inside the repository, never a junction, and the "
                     "script never writes through a junction. Human "
                     "investigation is required." % component)
        os.makedirs(manifest_dir, exist_ok=True)
        if os.path.isfile(manifest_file):
            with open(manifest_file, "r", encoding="utf-8") as handle:
                try:
                    on_disk = json.load(handle)
                except ValueError:
                    on_disk = None
            if on_disk != manifest:
                fail("an uncommitted manifest already exists at %s with "
                     "different content. Refusing to overwrite it. "
                     "Inspect it and run again." % manifest_path)
        # Atomic write: write to a temp file in the same directory,
        # flush and fsync it, then os.replace it onto the final path.
        # If the replace fails, the final path is untouched.
        temp_file = os.path.join(manifest_dir,
                                 ".%s.json.tmp" % revision)
        if os.path.lexists(temp_file):
            # A stale temp file from an interrupted run. Removing it
            # removes the temp file itself; if it is a symlink, the
            # target is untouched.
            os.unlink(temp_file)
        fd = os.open(temp_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                     0o644)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(manifest, indent=2, sort_keys=True))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_file, manifest_file)
        except BaseException:
            try:
                os.unlink(temp_file)
            except OSError:
                pass
            raise
        with open(manifest_file, "r", encoding="utf-8") as handle:
            if json.load(handle) != manifest:
                fail("the manifest just written at %s does not match the "
                     "captured environment. Aborting before committing."
                     % manifest_path)

        # Commit the manifest as a separate evidence commit containing
        # exactly the manifest file.
        run_git(repo, ["add", manifest_path])
        run_git(repo, ["commit", "--only", "-m",
                       "Add build manifest for evaluator revision %s"
                       % revision, "--", manifest_path])
        result = run_git(repo, ["rev-parse", "HEAD"])
        evidence_commit = result.stdout.strip()
        changed = run_git(repo, ["show", "--name-only", "--format=",
                                 evidence_commit])
        changed_files = [line for line in changed.stdout.splitlines()
                         if line.strip()]
        if changed_files != [manifest_path]:
            fail("the evidence commit %s contains files other than %s "
                 "(%s). The commit exists locally and has not been "
                 "pushed; do not push it. It is preserved for "
                 "investigation rather than reset or deleted. Human "
                 "inspection is required before proceeding."
                 % (evidence_commit, manifest_path,
                    ", ".join(changed_files)))
        # Read the manifest back from the evidence commit's tree and
        # compare it with the manifest captured before committing.
        # Verifying only the changed filename does not establish that
        # the committed bytes are correct.
        committed_manifest = read_manifest_from_commit(
            repo, evidence_commit, revision)
        if committed_manifest is None:
            fail("the evidence commit %s does not contain %s. The "
                 "commit exists locally and has not been pushed; do "
                 "not push it. It is preserved for investigation "
                 "rather than reset or deleted. Human inspection is "
                 "required before proceeding."
                 % (evidence_commit, manifest_path))
        if committed_manifest != manifest:
            fail("the manifest committed at evidence commit %s does "
                 "not match the manifest captured before committing. "
                 "The commit exists locally and has not been pushed; "
                 "do not push it. It is preserved for investigation "
                 "rather than reset or deleted. Human inspection is "
                 "required before proceeding." % evidence_commit)
        # The evidence commit must have exactly one parent. The
        # script creates it with git commit --only on a branch, which
        # always produces a single-parent commit; anything else means
        # the commit is not the evidence commit the procedure
        # describes. This is a hardening check: it is not expected to
        # trigger in practice.
        parents = commit_parent_count(repo, evidence_commit)
        if parents != 1:
            fail("the evidence commit %s has %d parent(s); an evidence "
                 "commit must have exactly one parent. The commit "
                 "exists locally and has not been pushed; do not push "
                 "it. It is preserved for investigation rather than "
                 "reset or deleted. Human inspection is required "
                 "before proceeding."
                 % (evidence_commit, parents))
        print("Evidence commit created: %s (contains exactly %s)."
              % (evidence_commit, manifest_path))

        # Create the governed tag pointing at the evidence commit.
        run_git(repo, ["tag", "-a", tag_name(revision), "-m",
                       "Build manifest evidence for evaluator revision %s"
                       % revision, evidence_commit])
        print("Created governed tag %s pointing at %s."
              % (tag_ref(revision), evidence_commit))

        # Push the evidence commit (on the current branch) and the tag.
        # The tag preflight runs before the branch push: if the remote
        # tag already exists pointing elsewhere, the script refuses
        # before publishing anything, instead of publishing the branch
        # and then refusing on the tag. A preflight narrows the race
        # window; it does not eliminate it: the remote tag could still
        # change after the preflight and before the push, so
        # push_tag_if_needed re-checks immediately before pushing and
        # the post-push verification detects a violation.
        if args.no_push:
            print("Push skipped (--no-push). The evidence commit and tag "
                  "exist locally but are NOT published. To publish them, "
                  "run the script again without --no-push, from the "
                  "release branch, with the same --revision. Do not push "
                  "them by hand: publication always goes through the "
                  "script's guarded path (branch scope check, ancestry "
                  "check, lease push, tag preflight, and post-push "
                  "verification).")
        else:
            check_remote_tag_preflight(repo, args.remote, revision,
                                       evidence_commit)
            remote_sha = check_branch_push_scope(repo, args.remote,
                                                 branch, evidence_commit)
            push_branch_with_lease(repo, args.remote, branch,
                                   remote_sha, evidence_commit)
            push_tag_if_needed(repo, args.remote, revision,
                               evidence_commit)
            verify_remote_tag(repo, args.remote, revision,
                              evidence_commit)
            verify_remote_branch(repo, args.remote, branch,
                                 evidence_commit)
            print("Pushed branch %s and tag %s to %s and verified the "
                  "remote state."
                  % (branch, tag_ref(revision), args.remote))
        print("Done. Manifest for evaluator revision %s is recorded at "
              "%s." % (revision, tag_ref(revision)))
        return 0
    except BuildError as error:
        print("REFUSED: %s" % error, file=sys.stderr)
        return 1
    except Exception as error:
        # An unexpected failure must never produce an uncontrolled
        # traceback or a false success state. Report it as a
        # standardized refusal naming the exception type and message.
        print("REFUSED: unexpected error (%s): %s"
              % (type(error).__name__, error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
